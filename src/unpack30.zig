//! RAR 3.x (`UnpVer == 29/36`) LZ29 + PPMd Variant H + RARVM filter decompressor
//! (`unpack30.cpp`).
//!
//! UnRAR source code may be used in any software to handle RAR archives without
//! limitations free of charge, but cannot be used to develop RAR (WinRAR)
//! compatible archiver and to re-create RAR compression algorithm, which is
//! proprietary. Distribution of modified UnRAR source code in separate form or
//! as a part of other software is permitted, provided that full text of this
//! paragraph, starting from "UnRAR source code" words, is included in license,
//! or in documentation if license is not available, and in source code comments
//! of resulting package.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const BitReader = @import("bit_reader.zig").BitReader;
const huffman = @import("huffman.zig");
const DecodeTable = huffman.DecodeTable;
const Window = @import("window.zig").Window;
const unpack50 = @import("unpack50.zig");
const PackedSource = unpack50.PackedSource;
const OutputSink = unpack50.OutputSink;
const UnpackError = unpack50.UnpackError;
const ppmd = @import("ppmd.zig");
const rarvm = @import("rarvm.zig");

const max_input_buf_size: usize = 0x8000;
const max3_inc_lz_match: usize = 0x101 + 3;
const low_dist_rep_count_init: u32 = 16;
const max3_unpack_filters: usize = 8192;

const l_decode = [28]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
const l_bits = [28]u5{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5 };
const sd_decode = [8]u8{ 0, 4, 8, 16, 32, 64, 128, 192 };
const sd_bits = [8]u5{ 2, 2, 3, 4, 5, 6, 6, 6 };

const DistTables = struct {
    decode: [huffman.dc30]u32,
    bits: [huffman.dc30]u5,
};

const dist_tables: DistTables = blk: {
    @setEvalBranchQuota(2000);
    const counts = [_]usize{ 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12 };
    var dt = DistTables{
        .decode = @splat(0),
        .bits = @splat(0),
    };
    var dist: u32 = 0;
    var slot: usize = 0;
    for (counts, 0..) |cnt, bit_len| {
        var j: usize = 0;
        while (j < cnt) : (j += 1) {
            dt.decode[slot] = dist;
            dt.bits[slot] = @intCast(bit_len);
            slot += 1;
            dist += @as(u32, 1) << @intCast(bit_len);
        }
    }
    break :blk dt;
};

const BlockType = enum { lz, ppm };

const BlockTables30 = struct {
    ld: DecodeTable = .{},
    dd: DecodeTable = .{},
    ldd: DecodeTable = .{},
    rd: DecodeTable = .{},
    bd: DecodeTable = .{},
};

const Filter30 = struct {
    block_start: usize = 0,
    block_length: usize = 0,
    next_window: bool = false,
    parent_filter: usize = 0,
    prg: rarvm.PreparedProgram = .{},
    active: bool = true,
};

pub const Unpack30 = struct {
    allocator: Allocator,
    window: Window,
    in_buf: []u8 = &.{},
    br: BitReader = BitReader.init(&.{}),
    read_top: usize = 0,
    read_border: usize = 0,
    active_source: ?PackedSource = null,

    old_dist: [4]usize = @splat(0),
    last_length: usize = 0,
    tables: BlockTables30 = .{},
    unp_old_table: [huffman.huff_table_size_30]u8 = @splat(0),
    tables_read: bool = false,
    prev_low_dist: u32 = 0,
    low_dist_rep_count: u32 = 0,

    block_type: BlockType = .lz,
    ppm_esc_char: u8 = 2,
    ppm: ppmd.ModelPPM,
    vm: rarvm.RarVM,

    filters: std.ArrayList(rarvm.StandardFilter) = .empty,
    old_filter_lengths: std.ArrayList(usize) = .empty,
    last_filter: usize = 0,
    prg_stack: std.ArrayList(Filter30) = .empty,

    dest_unp_size: u64 = 0,
    unp_size_unknown: bool = false,
    written_file_size: u64 = 0,

    pub fn init(allocator: Allocator) Unpack30 {
        return .{
            .allocator = allocator,
            .window = Window.init(allocator),
            .ppm = ppmd.ModelPPM.init(allocator),
            .vm = rarvm.RarVM.init(allocator),
        };
    }

    pub fn deinit(self: *Unpack30) void {
        self.window.deinit();
        self.ppm.deinit();
        self.vm.deinit();
        if (self.in_buf.len > 0) {
            self.allocator.free(self.in_buf);
            self.in_buf = &.{};
        }
        self.filters.deinit(self.allocator);
        self.old_filter_lengths.deinit(self.allocator);
        self.prg_stack.deinit(self.allocator);
    }

    pub fn decompress(
        self: *Unpack30,
        source: PackedSource,
        sink: OutputSink,
        win_size: u64,
        max_dict_size: u64,
        dest_unp_size: u64,
        unp_size_unknown: bool,
        solid: bool,
    ) UnpackError!void {
        if (self.in_buf.len == 0) {
            self.in_buf = try self.allocator.alloc(u8, max_input_buf_size);
        }
        // RAR3 always uses power-of-two windows <= 4 MiB (min 256 KiB via Window.configure)
        try self.window.configure(win_size, max_dict_size, solid);

        self.active_source = source;
        defer self.active_source = null;

        self.dest_unp_size = dest_unp_size;
        self.unp_size_unknown = unp_size_unknown;
        self.written_file_size = 0;

        if (!solid) {
            self.old_dist = @splat(0);
            self.last_length = 0;
            self.tables = .{};
            self.unp_old_table = @splat(0);
            self.tables_read = false;
            self.prev_low_dist = 0;
            self.low_dist_rep_count = 0;
            self.ppm_esc_char = 2;
            self.block_type = .lz;
            self.filters.clearRetainingCapacity();
            self.old_filter_lengths.clearRetainingCapacity();
            self.last_filter = 0;
        }
        self.prg_stack.clearRetainingCapacity();

        self.br = BitReader.init(self.in_buf[0..0]);
        self.read_top = 0;
        self.read_border = 0;

        try self.fillInputBuf(source);
        if (!solid or !self.tables_read) {
            if (!try self.readTables30(source)) return error.InvalidHuffmanTable;
        }

        while (true) {
            self.window.unp_ptr = self.window.wrapUp(self.window.unp_ptr);
            if (self.window.prev_ptr > self.window.unp_ptr) {
                self.window.first_win_done = true;
            }
            self.window.prev_ptr = self.window.unp_ptr;

            if (self.br.in_addr > self.read_border) {
                try self.fillInputBuf(source);
                if (self.br.in_addr >= self.read_top) break;
            }

            if (self.window.wr_ptr != self.window.unp_ptr and
                self.window.distanceMod(self.window.wr_ptr, self.window.unp_ptr) <= max3_inc_lz_match)
            {
                try self.flushWindowBuf30(sink);
                if (!self.unp_size_unknown and self.written_file_size > self.dest_unp_size) {
                    return;
                }
            }

            if (self.block_type == .ppm) {
                const ch = self.safePpmDecodeChar();
                if (ch < 0) break;
                const byte_ch: u8 = @intCast(ch);
                if (byte_ch == self.ppm_esc_char) {
                    const next_ch = self.safePpmDecodeChar();
                    if (next_ch == 0) {
                        if (!try self.readTables30(source)) break;
                        continue;
                    }
                    if (next_ch < 0 or next_ch == 2) break;
                    if (next_ch == 3) {
                        if (!try self.readVmCodePpm()) break;
                        continue;
                    }
                    if (next_ch == 4) {
                        var dist: usize = 0;
                        var len: usize = 0;
                        var failed = false;
                        var k: usize = 0;
                        while (k < 4) : (k += 1) {
                            const b = self.safePpmDecodeChar();
                            if (b < 0) {
                                failed = true;
                                break;
                            }
                            if (k == 3) {
                                len = @intCast(b);
                            } else {
                                dist = (dist << 8) | @as(usize, @intCast(b));
                            }
                        }
                        if (failed) break;
                        self.window.copyString(len + 32, dist + 2);
                        continue;
                    }
                    if (next_ch == 5) {
                        const len = self.safePpmDecodeChar();
                        if (len < 0) break;
                        self.window.copyString(@as(usize, @intCast(len)) + 4, 1);
                        continue;
                    }
                    // next_ch == 1: literal escape byte
                }
                self.window.putByte(byte_ch);
                continue;
            }

            const number = self.tables.ld.decode(&self.br);
            if (number < 256) {
                self.window.putByte(@truncate(number));
                continue;
            }

            if (number >= 271) {
                const slot = number - 271;
                if (slot >= l_decode.len) return error.CorruptCompressedData;
                var length: usize = @as(usize, l_decode[slot]) + 3;
                const l_bit = l_bits[slot];
                if (l_bit > 0) {
                    const rshift: u4 = @intCast(@as(u5, 16) - l_bit);
                    length += self.br.getBits16() >> rshift;
                    self.br.addBits(l_bit);
                }

                const dist_num = self.tables.dd.decode(&self.br);
                if (dist_num >= huffman.dc30) return error.CorruptCompressedData;
                var distance: usize = dist_tables.decode[dist_num] + 1;
                const d_bit = dist_tables.bits[dist_num];
                if (d_bit > 0) {
                    if (dist_num > 9) {
                        if (d_bit > 4) {
                            const rshift: u4 = @intCast(@as(u5, 20) - d_bit);
                            distance += @as(usize, self.br.getBits16() >> rshift) << 4;
                            self.br.addBits(d_bit - 4);
                        }
                        if (self.low_dist_rep_count > 0) {
                            self.low_dist_rep_count -= 1;
                            distance += self.prev_low_dist;
                        } else {
                            const low_dist = self.tables.ldd.decode(&self.br);
                            if (low_dist == 16) {
                                self.low_dist_rep_count = low_dist_rep_count_init - 1;
                                distance += self.prev_low_dist;
                            } else {
                                distance += low_dist;
                                self.prev_low_dist = low_dist;
                            }
                        }
                    } else {
                        const rshift: u4 = @intCast(@as(u5, 16) - d_bit);
                        distance += self.br.getBits16() >> rshift;
                        self.br.addBits(d_bit);
                    }
                }

                if (distance >= 0x2000) {
                    length += 1;
                    if (distance >= 0x4_0000) length += 1;
                }

                self.insertOldDist(distance);
                self.last_length = length;
                self.window.copyString(length, distance);
                continue;
            }

            if (number == 256) {
                if (!try self.readEndOfBlock(source)) break;
                continue;
            }

            if (number == 257) {
                if (!try self.readVmCode(source)) break;
                continue;
            }

            if (number == 258) {
                if (self.last_length != 0) {
                    self.window.copyString(self.last_length, self.old_dist[0]);
                }
                continue;
            }

            if (number < 263) {
                const dist_num: usize = number - 259;
                const distance = self.old_dist[dist_num];
                var idx: usize = dist_num;
                while (idx > 0) : (idx -= 1) {
                    self.old_dist[idx] = self.old_dist[idx - 1];
                }
                self.old_dist[0] = distance;

                const len_num = self.tables.rd.decode(&self.br);
                if (len_num >= l_decode.len) return error.CorruptCompressedData;
                var length: usize = @as(usize, l_decode[len_num]) + 2;
                const l_bit = l_bits[len_num];
                if (l_bit > 0) {
                    const rshift: u4 = @intCast(@as(u5, 16) - l_bit);
                    length += self.br.getBits16() >> rshift;
                    self.br.addBits(l_bit);
                }
                self.last_length = length;
                self.window.copyString(length, distance);
                continue;
            }

            // number in 263..270: short distance, length = 2
            const sd_slot = number - 263;
            var distance: usize = @as(usize, sd_decode[sd_slot]) + 1;
            const sd_bit = sd_bits[sd_slot];
            if (sd_bit > 0) {
                const rshift: u4 = @intCast(@as(u5, 16) - sd_bit);
                distance += self.br.getBits16() >> rshift;
                self.br.addBits(sd_bit);
            }
            self.insertOldDist(distance);
            self.last_length = 2;
            self.window.copyString(2, distance);
        }

        try self.flushWindowBuf30(sink);
    }

    inline fn insertOldDist(self: *Unpack30, distance: usize) void {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = distance;
    }

    fn ppmByteReader(self: *Unpack30) ppmd.ByteReader {
        return .{ .ctx = self, .getCharFn = ppmGetChar };
    }

    fn ppmGetChar(ctx: *anyopaque) u8 {
        const self: *Unpack30 = @ptrCast(@alignCast(ctx));
        if (self.br.in_addr > max_input_buf_size - 30) {
            if (self.active_source) |src| {
                self.fillInputBuf(src) catch {};
            }
        }
        if (self.br.in_addr >= self.read_top) return 0;
        const b = self.in_buf[self.br.in_addr];
        self.br.in_addr += 1;
        return b;
    }

    fn safePpmDecodeChar(self: *Unpack30) i16 {
        const ch = self.ppm.decodeChar(self.ppmByteReader());
        if (ch < 0) {
            self.ppm.cleanUp();
            self.block_type = .lz;
        }
        return ch;
    }

    fn fillInputBuf(self: *Unpack30, source: PackedSource) UnpackError!void {
        if (self.br.in_addr > self.read_top) return error.UnexpectedEndOfPackedData;
        var data_size: usize = self.read_top - self.br.in_addr;
        if (self.br.in_addr > max_input_buf_size / 2) {
            if (data_size > 0) {
                std.mem.copyForwards(u8, self.in_buf[0..data_size], self.in_buf[self.br.in_addr .. self.br.in_addr + data_size]);
            }
            self.br.in_addr = 0;
            self.read_top = data_size;
        } else {
            data_size = self.read_top;
        }
        if (data_size < max_input_buf_size) {
            const got = try source.read(self.in_buf[data_size..max_input_buf_size]);
            self.read_top += got;
        }
        self.br.buf = self.in_buf[0..self.read_top];
        self.read_border = self.read_top -| 30;
    }

    fn readEndOfBlock(self: *Unpack30, source: PackedSource) UnpackError!bool {
        const bit_field = self.br.getBits16();
        var new_table = false;
        var new_file = false;
        if ((bit_field & 0x8000) != 0) {
            new_table = true;
            self.br.addBits(1);
        } else {
            new_file = true;
            new_table = (bit_field & 0x4000) != 0;
            self.br.addBits(2);
        }
        self.tables_read = !new_table;
        if (new_file) return false;
        return self.readTables30(source);
    }

    fn readTables30(self: *Unpack30, source: PackedSource) UnpackError!bool {
        if (self.br.in_addr + 25 > self.read_top) {
            try self.fillInputBuf(source);
        }
        self.br.alignByte();
        const bit_field = self.br.getBits16();
        if ((bit_field & 0x8000) != 0) {
            self.block_type = .ppm;
            return try self.ppm.decodeInit(self.ppmByteReader(), &self.ppm_esc_char);
        }
        self.block_type = .lz;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;

        if ((bit_field & 0x4000) == 0) {
            self.unp_old_table = @splat(0);
        }
        self.br.addBits(2);

        var bit_length: [huffman.bc30]u8 = @splat(0);
        var i: usize = 0;
        while (i < huffman.bc30) {
            const len_val: u8 = @truncate(self.br.getBits16() >> 12);
            self.br.addBits(4);
            if (len_val == 15) {
                const zero_cnt: usize = self.br.getBits16() >> 12;
                self.br.addBits(4);
                if (zero_cnt == 0) {
                    bit_length[i] = 15;
                    i += 1;
                } else {
                    var rem = zero_cnt + 2;
                    while (rem > 0 and i < huffman.bc30) : (rem -= 1) {
                        bit_length[i] = 0;
                        i += 1;
                    }
                }
            } else {
                bit_length[i] = len_val;
                i += 1;
            }
        }
        self.tables.bd.build(&bit_length);

        var table: [huffman.huff_table_size_30]u8 = @splat(0);
        i = 0;
        while (i < huffman.huff_table_size_30) {
            if (self.br.in_addr + 5 > self.read_top) {
                try self.fillInputBuf(source);
            }
            const num = self.tables.bd.decode(&self.br);
            if (num < 16) {
                table[i] = @truncate((num + self.unp_old_table[i]) & 0x0f);
                i += 1;
            } else if (num < 18) {
                if (i == 0) return false;
                var n: usize = undefined;
                if (num == 16) {
                    n = (self.br.getBits16() >> 13) + 3;
                    self.br.addBits(3);
                } else {
                    n = (self.br.getBits16() >> 9) + 11;
                    self.br.addBits(7);
                }
                const prev = table[i - 1];
                while (n > 0 and i < huffman.huff_table_size_30) : (n -= 1) {
                    table[i] = prev;
                    i += 1;
                }
            } else {
                var n: usize = undefined;
                if (num == 18) {
                    n = (self.br.getBits16() >> 13) + 3;
                    self.br.addBits(3);
                } else {
                    n = (self.br.getBits16() >> 9) + 11;
                    self.br.addBits(7);
                }
                while (n > 0 and i < huffman.huff_table_size_30) : (n -= 1) {
                    table[i] = 0;
                    i += 1;
                }
            }
        }
        self.tables_read = true;
        if (self.br.in_addr > self.read_top) return false;

        self.tables.ld.build(table[0..huffman.nc30]);
        self.tables.dd.build(table[huffman.nc30 .. huffman.nc30 + huffman.dc30]);
        self.tables.ldd.build(table[huffman.nc30 + huffman.dc30 .. huffman.nc30 + huffman.dc30 + huffman.ldc30]);
        self.tables.rd.build(table[huffman.nc30 + huffman.dc30 + huffman.ldc30 .. huffman.huff_table_size_30]);
        self.unp_old_table = table;
        return true;
    }

    fn readVmCode(self: *Unpack30, source: PackedSource) UnpackError!bool {
        const first_byte: u8 = @truncate(self.br.getBits16() >> 8);
        self.br.addBits(8);
        var length: usize = (first_byte & 7) + 1;
        if (length == 7) {
            length = (self.br.getBits16() >> 8) + 7;
            self.br.addBits(8);
        } else if (length == 8) {
            length = self.br.getBits16();
            self.br.addBits(16);
        }
        if (length == 0) return false;

        const code = try self.allocator.alloc(u8, length);
        defer self.allocator.free(code);
        var i: usize = 0;
        while (i < length) : (i += 1) {
            if (self.br.in_addr + 1 >= self.read_top) {
                try self.fillInputBuf(source);
                if (self.br.in_addr >= self.read_top and i + 1 < length) return false;
            }
            code[i] = @truncate(self.br.getBits16() >> 8);
            self.br.addBits(8);
        }
        return self.addVmCode(first_byte, code);
    }

    fn readVmCodePpm(self: *Unpack30) UnpackError!bool {
        const fb_i = self.safePpmDecodeChar();
        if (fb_i < 0) return false;
        const first_byte: u8 = @intCast(fb_i);
        var length: usize = (first_byte & 7) + 1;
        if (length == 7) {
            const b1 = self.safePpmDecodeChar();
            if (b1 < 0) return false;
            length = @as(usize, @intCast(b1)) + 7;
        } else if (length == 8) {
            const b1 = self.safePpmDecodeChar();
            const b2 = self.safePpmDecodeChar();
            if (b1 < 0 or b2 < 0) return false;
            length = @as(usize, @intCast(b1)) * 256 + @as(usize, @intCast(b2));
        }
        if (length == 0) return false;

        const code = try self.allocator.alloc(u8, length);
        defer self.allocator.free(code);
        for (code) |*dst| {
            const ch = self.safePpmDecodeChar();
            if (ch < 0) return false;
            dst.* = @intCast(ch);
        }
        return self.addVmCode(first_byte, code);
    }

    fn addVmCode(self: *Unpack30, first_byte: u8, code: []const u8) UnpackError!bool {
        var vm_br = BitReader.init(code);
        try self.vm.ensureMemory();

        var filt_pos: usize = undefined;
        if ((first_byte & 0x80) != 0) {
            const raw_pos = rarvm.RarVM.readData(&vm_br);
            if (raw_pos == 0) {
                self.filters.clearRetainingCapacity();
                self.old_filter_lengths.clearRetainingCapacity();
                self.last_filter = 0;
                self.prg_stack.clearRetainingCapacity();
                filt_pos = 0;
            } else {
                filt_pos = raw_pos - 1;
            }
        } else {
            filt_pos = self.last_filter;
        }

        if (filt_pos > self.filters.items.len or filt_pos > self.old_filter_lengths.items.len) return false;
        self.last_filter = filt_pos;
        const new_filter = (filt_pos == self.filters.items.len);

        if (new_filter) {
            if (filt_pos > max3_unpack_filters) return false;
            try self.filters.append(self.allocator, .none);
            try self.old_filter_lengths.append(self.allocator, 0);
        }

        if (self.prg_stack.items.len > max3_unpack_filters) return false;

        var block_start: usize = rarvm.RarVM.readData(&vm_br);
        if ((first_byte & 0x40) != 0) block_start += 258;

        var flt = Filter30{
            .parent_filter = filt_pos,
            .block_start = (block_start + self.window.unp_ptr) % self.window.max_win_size,
            .next_window = (self.window.wr_ptr != self.window.unp_ptr) and
                (self.window.distanceMod(self.window.wr_ptr, self.window.unp_ptr) <= block_start),
        };

        if ((first_byte & 0x20) != 0) {
            flt.block_length = rarvm.RarVM.readData(&vm_br);
            self.old_filter_lengths.items[filt_pos] = flt.block_length;
        } else {
            flt.block_length = self.old_filter_lengths.items[filt_pos];
        }

        flt.prg.init_r = @splat(0);
        flt.prg.init_r[4] = @truncate(flt.block_length);

        if ((first_byte & 0x10) != 0) {
            const init_mask: u8 = @truncate(vm_br.getBits16() >> 9);
            vm_br.addBits(7);
            var reg: usize = 0;
            while (reg < 7) : (reg += 1) {
                const bit: u8 = @as(u8, 1) << @intCast(reg);
                if ((init_mask & bit) != 0) {
                    flt.prg.init_r[reg] = rarvm.RarVM.readData(&vm_br);
                }
            }
        }

        if (new_filter) {
            const vm_code_size: usize = rarvm.RarVM.readData(&vm_br);
            if (vm_code_size == 0 or vm_code_size >= 0x1_0000 or vm_br.in_addr + vm_code_size > code.len) {
                return false;
            }
            const vm_code = try self.allocator.alloc(u8, vm_code_size);
            defer self.allocator.free(vm_code);
            for (vm_code) |*b| {
                b.* = @truncate(vm_br.getBits16() >> 8);
                vm_br.addBits(8);
            }
            self.filters.items[filt_pos] = rarvm.RarVM.prepare(vm_code);
        }

        flt.prg.filter_type = self.filters.items[filt_pos];
        try self.prg_stack.append(self.allocator, flt);
        return true;
    }

    fn flushWindowBuf30(self: *Unpack30, sink: OutputSink) UnpackError!void {
        var written_border = self.window.wr_ptr;
        var write_size = self.window.distanceMod(self.window.unp_ptr, written_border);

        var idx: usize = 0;
        while (idx < self.prg_stack.items.len) : (idx += 1) {
            const flt = &self.prg_stack.items[idx];
            if (!flt.active) continue;
            if (flt.next_window) {
                flt.next_window = false;
                continue;
            }

            const block_start = flt.block_start;
            const block_length = flt.block_length;
            if (self.window.distanceMod(block_start, written_border) < write_size) {
                if (written_border != block_start) {
                    try self.writeWindowArea(written_border, block_start, sink);
                    written_border = block_start;
                    write_size = self.window.distanceMod(self.window.unp_ptr, written_border);
                }
                if (block_length <= write_size) {
                    const block_end = (block_start + block_length) % self.window.max_win_size;
                    try self.vm.ensureMemory();
                    if (block_length <= rarvm.vm_mem_size) {
                        self.window.copyOut(block_start, self.vm.mem[0..block_length]);
                    }
                    flt.prg.init_r[6] = @truncate(self.written_file_size);
                    var filtered = self.vm.execute(&flt.prg);
                    flt.active = false;

                    while (idx + 1 < self.prg_stack.items.len) {
                        const next_flt = &self.prg_stack.items[idx + 1];
                        if (!next_flt.active or
                            next_flt.block_start != block_start or
                            next_flt.block_length != filtered.len or
                            next_flt.next_window)
                        {
                            break;
                        }
                        self.vm.setMemory(0, filtered);
                        next_flt.prg.init_r[6] = @truncate(self.written_file_size);
                        filtered = self.vm.execute(&next_flt.prg);
                        idx += 1;
                        next_flt.active = false;
                    }

                    try self.writeDataCapped(filtered, sink);
                    written_border = block_end;
                    write_size = self.window.distanceMod(self.window.unp_ptr, written_border);
                } else {
                    for (self.prg_stack.items[idx..]) |*rem_flt| {
                        if (rem_flt.active) rem_flt.next_window = false;
                    }
                    self.window.wr_ptr = written_border;
                    return;
                }
            }
        }

        // Compact active stack entries
        var w_idx: usize = 0;
        for (self.prg_stack.items) |item| {
            if (item.active) {
                self.prg_stack.items[w_idx] = item;
                w_idx += 1;
            }
        }
        self.prg_stack.shrinkRetainingCapacity(w_idx);

        try self.writeWindowArea(written_border, self.window.unp_ptr, sink);
        self.window.wr_ptr = self.window.unp_ptr;
    }

    fn writeWindowArea(self: *Unpack30, start_ptr: usize, end_ptr: usize, sink: OutputSink) UnpackError!void {
        if (end_ptr == start_ptr) return;
        if (end_ptr < start_ptr) {
            try self.writeDataCapped(self.window.buf[start_ptr..self.window.max_win_size], sink);
            try self.writeDataCapped(self.window.buf[0..end_ptr], sink);
        } else {
            try self.writeDataCapped(self.window.buf[start_ptr..end_ptr], sink);
        }
    }

    fn writeDataCapped(self: *Unpack30, data: []const u8, sink: OutputSink) UnpackError!void {
        if (data.len == 0) return;
        if (self.unp_size_unknown) {
            try sink.write(data);
            self.written_file_size += data.len;
            return;
        }
        if (self.written_file_size >= self.dest_unp_size) return;
        const left = self.dest_unp_size - self.written_file_size;
        const to_write: usize = @intCast(@min(@as(u64, data.len), left));
        if (to_write > 0) try sink.write(data[0..to_write]);
        self.written_file_size += data.len;
    }
};

const TestBitWriter30 = struct {
    allocator: Allocator,
    bytes: std.ArrayList(u8) = .empty,
    cur: u8 = 0,
    bits: u4 = 0,

    fn deinit(self: *TestBitWriter30) void {
        self.bytes.deinit(self.allocator);
    }

    fn writeBits(self: *TestBitWriter30, val: u32, count: u6) !void {
        var rem = count;
        while (rem > 0) {
            rem -= 1;
            const sh: u5 = @intCast(rem);
            self.cur = (self.cur << 1) | @as(u8, @truncate((val >> sh) & 1));
            self.bits += 1;
            if (self.bits == 8) {
                try self.bytes.append(self.allocator, self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }
    }

    fn flush(self: *TestBitWriter30) ![]const u8 {
        if (self.bits > 0) {
            const sh: u3 = @intCast(8 - self.bits);
            try self.bytes.append(self.allocator, self.cur << sh);
            self.cur = 0;
            self.bits = 0;
        }
        return self.bytes.items;
    }
};

const SliceSource30 = struct {
    data: []const u8,
    pos: usize = 0,

    fn readFn(ctx: *anyopaque, dst: []u8) anyerror!usize {
        const self: *SliceSource30 = @ptrCast(@alignCast(ctx));
        const n = @min(self.data.len - self.pos, dst.len);
        @memcpy(dst[0..n], self.data[self.pos .. self.pos + n]);
        self.pos += n;
        return n;
    }

    fn source(self: *SliceSource30) PackedSource {
        return .{ .ctx = self, .readFn = readFn };
    }
};

const ListSink30 = struct {
    allocator: Allocator,
    list: std.ArrayList(u8) = .empty,

    fn deinit(self: *ListSink30) void {
        self.list.deinit(self.allocator);
    }

    fn writeFn(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *ListSink30 = @ptrCast(@alignCast(ctx));
        try self.list.appendSlice(self.allocator, data);
    }

    fn sink(self: *ListSink30) OutputSink {
        return .{ .ctx = self, .writeFn = writeFn };
    }
};

test "Unpack30 LZ29 literals, LZ match, and ReadEndOfBlock EOF" {
    // RAR3 ReadTables30 header:
    //   2 bits: 00 (LZ mode, clear old table)
    //   BD (20 x 4-bit): sym0=1(0), sym2=2(10), sym19=2(11)
    //   LD (299): 'X'(88)=len2(00), 'Y'(89)=len2(01), 256(EOB)=len2(10), 271(len=3)=len2(11)
    //   DD (60): sym0(dist=1)=len2(00), sym1(dist=2)=len2(01), sym2(dist=3)=len2(10), sym3(dist=4)=len2(11)
    //   LDD (17) + RD (28) = all zeros
    var bw = TestBitWriter30{ .allocator = testing.allocator };
    defer bw.deinit();

    try bw.writeBits(0b00, 2); // LZ + reset old table
    const bd_lens = [20]u4{ 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    for (bd_lens) |l| try bw.writeBits(l, 4);

    // 88 zeros: sym19 (11) + (88-11=77)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(88 - 11, 7);
    // sym 88 ('X') = len2, sym 89 ('Y') = len2
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b10, 2);
    // 90..255 = 166 zeros -> 138 (11 + 127) + 28 (11 + 17)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(127, 7);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(28 - 11, 7);
    // sym 256 (EOB) = len2
    try bw.writeBits(0b10, 2);
    // 257..270 = 14 zeros -> sym19 (11) + (14-11=3)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(14 - 11, 7);
    // sym 271 (match len=3) = len2
    try bw.writeBits(0b10, 2);
    // 272..298 = 27 zeros -> sym19 (11) + (27-11=16)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(27 - 11, 7);
    // DD[0..3] = len2 each
    try bw.writeBits(0b10_10_10_10, 8);
    // Remaining 56 + 17 + 28 = 101 zeros -> sym19 (11) + (101-11=90)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(101 - 11, 7);

    // Tokens: 'X'(00), 'Y'(01), match len=3 dist=2 (11 + 01 -> "XYX"), EOB(10) + "00"(new file, no new table)
    try bw.writeBits(0b00, 2);
    try bw.writeBits(0b01, 2);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(0b01, 2);
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b00, 2);

    const packed_data = try bw.flush();

    var unp = Unpack30.init(testing.allocator);
    defer unp.deinit();

    var src = SliceSource30{ .data = packed_data };
    var sink = ListSink30{ .allocator = testing.allocator };
    defer sink.deinit();

    try unp.decompress(src.source(), sink.sink(), 256 * 1024, 512 * 1024, 5, false, false);
    try testing.expectEqualStrings("XYXYX", sink.list.items);
}
