//! RAR 5.0 / 7.0 LZ decompressor and byte filters (`DELTA`, `E8`, `E8E9`, `ARM`)
//! with solid-archive window and repeat-distance continuity (`unpack50.cpp`).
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
const builtin = @import("builtin");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const BitReader = @import("bit_reader.zig").BitReader;
const huffman = @import("huffman.zig");
const DecodeTable = huffman.DecodeTable;
const Window = @import("window.zig").Window;
const WindowError = @import("window.zig").WindowError;
const unpack_max_write = @import("window.zig").unpack_max_write;
const max_inc_lz_match = @import("window.zig").max_inc_lz_match;

const max_input_buf_size: usize = 0x8000; // 32 KiB (`BitInput::MAX_SIZE`)
const max_unpack_filters: usize = 8192;
const max_filter_block_size: usize = 0x40_0000; // 4 MiB
const max_mt_block_size: usize = 0x20000; // 128 KiB (`unpack50mt.cpp`)
const max_mt_threads: usize = 8;
const max_mt_batch_buf: usize = 4 * 1024 * 1024; // 4 MiB batch buffer

pub const UnpackError = error{
    CorruptCompressedData,
    InvalidBlockHeader,
    InvalidHuffmanTable,
    UnexpectedEndOfPackedData,
    OutputWriteFailed,
    InputReadFailed,
} || WindowError;

pub const PackedSource = struct {
    ctx: *anyopaque,
    /// Reads up to `dst.len` packed (already decrypted if encrypted) bytes.
    /// Returns `0` at end of packed file data.
    readFn: *const fn (ctx: *anyopaque, dst: []u8) anyerror!usize,

    pub fn read(self: PackedSource, dst: []u8) UnpackError!usize {
        return self.readFn(self.ctx, dst) catch return error.InputReadFailed;
    }
};

pub const OutputSink = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, data: []const u8) anyerror!void,

    pub fn write(self: OutputSink, data: []const u8) UnpackError!void {
        self.writeFn(self.ctx, data) catch return error.OutputWriteFailed;
    }
};

const FilterType = enum(u3) {
    delta = 0,
    e8 = 1,
    e8e9 = 2,
    arm = 3,
    none = 7,
};

const UnpackFilter = struct {
    filter_type: FilterType = .none,
    block_start: usize = 0,
    block_length: usize = 0,
    channels: u8 = 1,
    next_window: bool = false,
};

const BlockHeader = struct {
    block_size: i64 = -1,
    block_bit_size: u8 = 0,
    block_start: usize = 0,
    last_block_in_file: bool = false,
    table_present: bool = false,
};

const BlockTables = struct {
    ld: DecodeTable = .{},
    dd: DecodeTable = .{},
    ldd: DecodeTable = .{},
    rd: DecodeTable = .{},
    bd: DecodeTable = .{},
};

pub const Unpack50 = struct {
    allocator: Allocator,
    window: Window,
    in_buf: []u8 = &.{},
    br: BitReader = BitReader.init(&.{}),
    read_top: usize = 0,
    read_border: usize = 0,

    old_dist: [4]usize = @splat(std.math.maxInt(usize)),
    last_length: usize = 0,
    tables: BlockTables = .{},
    tables_read: bool = false,
    extra_dist: bool = false,
    block_header: BlockHeader = .{},

    filters: std.ArrayList(UnpackFilter) = .empty,
    filter_src_mem: std.ArrayList(u8) = .empty,
    filter_dst_mem: std.ArrayList(u8) = .empty,

    dest_unp_size: u64 = 0,
    unp_size_unknown: bool = false,
    written_file_size: u64 = 0,
    threads: u32 = 1,

    pub fn init(allocator: Allocator) Unpack50 {
        return .{
            .allocator = allocator,
            .window = Window.init(allocator),
        };
    }

    pub fn deinit(self: *Unpack50) void {
        self.window.deinit();
        if (self.in_buf.len > 0) {
            self.allocator.free(self.in_buf);
            self.in_buf = &.{};
        }
        self.filters.deinit(self.allocator);
        self.filter_src_mem.deinit(self.allocator);
        self.filter_dst_mem.deinit(self.allocator);
    }

    /// Decompresses a RAR 5.0 (`unp_ver == 50`) or RAR 7.0 (`unp_ver == 70`) file stream.
    /// When `solid == true`, preserves sliding window, `old_dist`, `last_length`, and Huffman tables.
    /// When `self.threads > 1` (and target is multi-threaded), decodes consecutive blocks <= 128 KiB
    /// in parallel across worker threads and replays decoded tokens in order.
    pub fn decompress(
        self: *Unpack50,
        source: PackedSource,
        sink: OutputSink,
        win_size: u64,
        max_dict_size: u64,
        dest_unp_size: u64,
        unp_size_unknown: bool,
        unp_ver: u16,
        solid: bool,
    ) UnpackError!void {
        try self.window.configure(win_size, max_dict_size, solid);

        self.extra_dist = (unp_ver == 70);
        self.dest_unp_size = dest_unp_size;
        self.unp_size_unknown = unp_size_unknown;
        self.written_file_size = 0;

        if (!solid) {
            self.old_dist = @splat(std.math.maxInt(usize));
            self.last_length = 0;
            self.tables = .{};
            self.tables_read = false;
        }
        self.filters.clearRetainingCapacity();

        if (!builtin.single_threaded and self.threads > 1) {
            return self.decompressMT(source, sink);
        }
        return self.decompressSingle(source, sink);
    }

    fn decompressSingle(
        self: *Unpack50,
        source: PackedSource,
        sink: OutputSink,
    ) UnpackError!void {
        if (self.in_buf.len == 0) {
            self.in_buf = try self.allocator.alloc(u8, max_input_buf_size);
        }

        self.br = BitReader.init(self.in_buf[0..0]);
        self.read_top = 0;
        self.read_border = 0;
        self.block_header = .{ .block_size = -1 };

        try self.fillInputBuf(source);
        try self.readBlockHeader(source);
        try self.readTables(source);
        if (!self.tables_read) return error.InvalidHuffmanTable;

        while (true) {
            self.window.unp_ptr = self.window.wrapUp(self.window.unp_ptr);
            if (self.window.prev_ptr > self.window.unp_ptr) {
                self.window.first_win_done = true;
            }
            self.window.prev_ptr = self.window.unp_ptr;

            if (self.br.in_addr >= self.read_border) {
                var file_done = false;
                while (self.atBlockEnd()) {
                    if (self.block_header.last_block_in_file) {
                        file_done = true;
                        break;
                    }
                    try self.readBlockHeader(source);
                    try self.readTables(source);
                }
                if (file_done) break;
                try self.fillInputBuf(source);
                if (self.br.in_addr >= self.read_top) break;
            }

            if (self.window.write_border != self.window.unp_ptr and
                self.window.distanceMod(self.window.write_border, self.window.unp_ptr) <= max_inc_lz_match)
            {
                try self.flushWindowBuf(sink);
                if (!self.unp_size_unknown and self.written_file_size > self.dest_unp_size) {
                    return;
                }
            }

            const main_slot = self.tables.ld.decode(&self.br);
            if (main_slot < 256) {
                self.window.putByte(@truncate(main_slot));
                continue;
            }

            if (main_slot >= 262) {
                var length = self.slotToLength(main_slot - 262);
                const dist_slot = self.tables.dd.decode(&self.br);

                var distance: usize = 1;
                var d_bits: u6 = 0;
                if (dist_slot < 4) {
                    distance += dist_slot;
                } else {
                    d_bits = @intCast((dist_slot / 2) - 1);
                    const base: usize = @as(usize, 2 | (dist_slot & 1));
                    if (d_bits >= @bitSizeOf(usize)) {
                        distance = std.math.maxInt(usize);
                    } else {
                        distance +|= base << @intCast(d_bits);
                    }
                }

                if (d_bits > 0) {
                    if (d_bits >= 4) {
                        if (d_bits > 4) {
                            const extra_bits: u6 = d_bits - 4;
                            const raw_hi: u64 = if (d_bits > 36) blk: {
                                const rshift: u6 = @intCast(@as(u7, 68) - d_bits);
                                break :blk self.br.getBits64() >> rshift;
                            } else blk: {
                                const rshift: u5 = @intCast(36 - d_bits);
                                break :blk @as(u64, self.br.getBits32() >> rshift);
                            };
                            self.br.addBits(extra_bits);
                            const shifted = raw_hi << 4;
                            if (shifted > std.math.maxInt(usize)) {
                                distance = std.math.maxInt(usize);
                            } else {
                                distance +|= @intCast(shifted);
                            }
                        }
                        const low_dist = self.tables.ldd.decode(&self.br);
                        distance +|= low_dist;

                        if (@sizeOf(usize) == 4 and d_bits >= 30) {
                            distance = std.math.maxInt(usize);
                        }
                    } else {
                        const rshift: u4 = @intCast(16 - d_bits);
                        distance +|= self.br.getBits16() >> rshift;
                        self.br.addBits(d_bits);
                    }
                }

                if (distance > 0x100) {
                    length += 1;
                    if (distance > 0x2000) {
                        length += 1;
                        if (distance > 0x4_0000) {
                            length += 1;
                        }
                    }
                }

                self.insertOldDist(distance);
                self.last_length = length;
                self.window.copyString(length, distance);
                continue;
            }

            if (main_slot == 256) {
                const flt = try self.readFilter(source);
                try self.addFilter(flt, sink);
                continue;
            }

            if (main_slot == 257) {
                if (self.last_length != 0) {
                    self.window.copyString(self.last_length, self.old_dist[0]);
                }
                continue;
            }

            // main_slot in 258..261 -> repeat distance 0..3
            const dist_num: usize = main_slot - 258;
            const distance = self.old_dist[dist_num];
            var idx: usize = dist_num;
            while (idx > 0) : (idx -= 1) {
                self.old_dist[idx] = self.old_dist[idx - 1];
            }
            self.old_dist[0] = distance;

            const len_slot = self.tables.rd.decode(&self.br);
            const length = self.slotToLength(len_slot);
            self.last_length = length;
            self.window.copyString(length, distance);
        }

        try self.flushWindowBuf(sink);
    }

    inline fn insertOldDist(self: *Unpack50, distance: usize) void {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = distance;
    }

    inline fn slotToLength(self: *Unpack50, slot: u32) usize {
        var length: usize = 2;
        var l_bits: u5 = 0;
        if (slot < 8) {
            length += slot;
        } else {
            l_bits = @intCast((slot / 4) - 1);
            length += @as(usize, 4 | (slot & 3)) << l_bits;
        }
        if (l_bits > 0) {
            const rshift: u4 = @intCast(@as(u5, 16) - l_bits);
            length += self.br.getBits16() >> rshift;
            self.br.addBits(l_bits);
        }
        return length;
    }

    fn atBlockEnd(self: *const Unpack50) bool {
        if (self.block_header.block_size < 0) return false;
        const end_byte: i64 = @as(i64, @intCast(self.block_header.block_start)) + self.block_header.block_size - 1;
        const cur_addr: i64 = @intCast(self.br.in_addr);
        if (cur_addr > end_byte) return true;
        if (cur_addr == end_byte and self.br.in_bit >= self.block_header.block_bit_size) return true;
        return false;
    }

    fn fillInputBuf(self: *Unpack50, source: PackedSource) UnpackError!void {
        if (self.br.in_addr > self.read_top) return error.UnexpectedEndOfPackedData;
        var data_size: usize = self.read_top - self.br.in_addr;

        if (self.block_header.block_size >= 0) {
            const consumed: i64 = @as(i64, @intCast(self.br.in_addr)) - @as(i64, @intCast(self.block_header.block_start));
            self.block_header.block_size -= consumed;
        }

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
        self.block_header.block_start = self.br.in_addr;
        if (self.block_header.block_size >= 0) {
            const end_limit_i64: i64 = @as(i64, @intCast(self.block_header.block_start)) + self.block_header.block_size - 1;
            const end_limit: usize = if (end_limit_i64 <= 0) 0 else @intCast(end_limit_i64);
            self.read_border = @min(self.read_border, end_limit);
        }
    }

    fn readBlockHeader(self: *Unpack50, source: PackedSource) UnpackError!void {
        if (self.br.in_addr + 7 > self.read_top) {
            try self.fillInputBuf(source);
        }
        self.br.alignByte();

        const block_flags: u8 = @truncate(self.br.getBits16() >> 8);
        self.br.addBits(8);
        const byte_count: usize = ((block_flags >> 3) & 3) + 1;
        if (byte_count == 4) return error.InvalidBlockHeader;

        const block_bit_size: u8 = (block_flags & 7) + 1;
        const saved_checksum: u8 = @truncate(self.br.getBits16() >> 8);
        self.br.addBits(8);

        var block_size: u32 = 0;
        var i: usize = 0;
        while (i < byte_count) : (i += 1) {
            const b: u32 = self.br.getBits16() >> 8;
            self.br.addBits(8);
            const shift: u5 = @intCast(i * 8);
            block_size |= b << shift;
        }

        const expected_checksum: u8 = 0x5a ^
            block_flags ^
            @as(u8, @truncate(block_size)) ^
            @as(u8, @truncate(block_size >> 8)) ^
            @as(u8, @truncate(block_size >> 16));
        if (expected_checksum != saved_checksum) return error.InvalidBlockHeader;

        self.block_header = .{
            .block_size = @intCast(block_size),
            .block_bit_size = block_bit_size,
            .block_start = self.br.in_addr,
            .last_block_in_file = (block_flags & 0x40) != 0,
            .table_present = (block_flags & 0x80) != 0,
        };

        const end_limit_i64: i64 = @as(i64, @intCast(self.block_header.block_start)) + self.block_header.block_size - 1;
        const end_limit: usize = if (end_limit_i64 <= 0) 0 else @intCast(end_limit_i64);
        self.read_border = @min(self.read_border, end_limit);
    }

    fn readTables(self: *Unpack50, source: PackedSource) UnpackError!void {
        if (!self.block_header.table_present) return;

        if (self.br.in_addr + 25 > self.read_top) {
            try self.fillInputBuf(source);
        }

        var bit_length: [huffman.bc]u8 = @splat(0);
        var i: usize = 0;
        while (i < huffman.bc) {
            const len_val: u8 = @truncate(self.br.getBits16() >> 12);
            self.br.addBits(4);
            if (len_val == 15) {
                const zero_count: usize = self.br.getBits16() >> 12;
                self.br.addBits(4);
                if (zero_count == 0) {
                    bit_length[i] = 15;
                    i += 1;
                } else {
                    var rem = zero_count + 2;
                    while (rem > 0 and i < huffman.bc) : (rem -= 1) {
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

        var table: [huffman.huff_table_size_ext]u8 = @splat(0);
        const table_size: usize = if (self.extra_dist) huffman.huff_table_size_ext else huffman.huff_table_size_base;
        i = 0;
        while (i < table_size) {
            if (self.br.in_addr + 5 > self.read_top) {
                try self.fillInputBuf(source);
            }
            const num = self.tables.bd.decode(&self.br);
            if (num < 16) {
                table[i] = @truncate(num);
                i += 1;
            } else if (num < 18) {
                if (i == 0) return error.InvalidHuffmanTable;
                var n: usize = undefined;
                if (num == 16) {
                    n = (self.br.getBits16() >> 13) + 3;
                    self.br.addBits(3);
                } else {
                    n = (self.br.getBits16() >> 9) + 11;
                    self.br.addBits(7);
                }
                const prev = table[i - 1];
                while (n > 0 and i < table_size) : (n -= 1) {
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
                while (n > 0 and i < table_size) : (n -= 1) {
                    table[i] = 0;
                    i += 1;
                }
            }
        }

        self.tables_read = true;
        if (self.br.in_addr > self.read_top) return error.InvalidHuffmanTable;

        const d_codes: usize = if (self.extra_dist) huffman.dcx else huffman.dcb;
        self.tables.ld.build(table[0..huffman.nc]);
        self.tables.dd.build(table[huffman.nc .. huffman.nc + d_codes]);
        self.tables.ldd.build(table[huffman.nc + d_codes .. huffman.nc + d_codes + huffman.ldc]);
        self.tables.rd.build(table[huffman.nc + d_codes + huffman.ldc .. table_size]);
    }

    fn readFilterData(self: *Unpack50) u32 {
        const byte_count: usize = (self.br.getBits16() >> 14) + 1;
        self.br.addBits(2);
        var data: u32 = 0;
        var i: usize = 0;
        while (i < byte_count) : (i += 1) {
            const b: u32 = self.br.getBits16() >> 8;
            self.br.addBits(8);
            const shift: u5 = @intCast(i * 8);
            data |= b << shift;
        }
        return data;
    }

    fn readFilter(self: *Unpack50, source: PackedSource) UnpackError!UnpackFilter {
        if (self.br.in_addr + 16 > self.read_top) {
            try self.fillInputBuf(source);
        }

        const block_start = self.readFilterData();
        var block_length: usize = self.readFilterData();
        if (block_length > max_filter_block_size) block_length = 0;

        const raw_type: u3 = @truncate(self.br.getBits16() >> 13);
        self.br.addBits(3);
        const flt_type: FilterType = switch (raw_type) {
            0 => .delta,
            1 => .e8,
            2 => .e8e9,
            3 => .arm,
            else => .none,
        };

        var channels: u8 = 1;
        if (flt_type == .delta) {
            channels = @intCast((self.br.getBits16() >> 11) + 1);
            self.br.addBits(5);
        }

        return .{
            .filter_type = flt_type,
            .block_start = block_start,
            .block_length = block_length,
            .channels = channels,
        };
    }

    fn addFilter(self: *Unpack50, flt_in: UnpackFilter, sink: OutputSink) UnpackError!void {
        if (self.filters.items.len >= max_unpack_filters) {
            try self.flushWindowBuf(sink);
            if (self.filters.items.len >= max_unpack_filters) {
                self.filters.clearRetainingCapacity();
            }
        }

        var flt = flt_in;
        flt.next_window = (self.window.wr_ptr != self.window.unp_ptr) and
            (self.window.distanceMod(self.window.wr_ptr, self.window.unp_ptr) <= flt.block_start);
        flt.block_start = (flt.block_start + self.window.unp_ptr) % self.window.max_win_size;
        try self.filters.append(self.allocator, flt);
    }

    fn flushWindowBuf(self: *Unpack50, sink: OutputSink) UnpackError!void {
        var written_border = self.window.wr_ptr;
        const full_write_size = self.window.distanceMod(self.window.unp_ptr, written_border);
        var write_size_left = full_write_size;
        var not_all_filters = false;

        for (self.filters.items, 0..) |*flt, idx| {
            if (flt.filter_type == .none) continue;
            if (flt.next_window) {
                if (self.window.distanceMod(flt.block_start, self.window.wr_ptr) <= full_write_size) {
                    flt.next_window = false;
                }
                continue;
            }

            const block_start = flt.block_start;
            const block_length = flt.block_length;
            if (self.window.distanceMod(block_start, written_border) < write_size_left) {
                if (written_border != block_start) {
                    try self.writeWindowArea(written_border, block_start, sink);
                    written_border = block_start;
                    write_size_left = self.window.distanceMod(self.window.unp_ptr, written_border);
                }
                if (block_length <= write_size_left) {
                    if (block_length > 0) {
                        const block_end = self.window.wrapUp(block_start + block_length);
                        try self.filter_src_mem.resize(self.allocator, block_length);
                        self.window.copyOut(block_start, self.filter_src_mem.items);

                        const out_slice = try self.applyFilter(self.filter_src_mem.items, flt.*);
                        flt.filter_type = .none;

                        if (out_slice) |filtered| {
                            try self.writeDataCapped(filtered, sink);
                        } else {
                            self.written_file_size += block_length;
                        }
                        written_border = block_end;
                        write_size_left = self.window.distanceMod(self.window.unp_ptr, written_border);
                    } else {
                        flt.filter_type = .none;
                    }
                } else {
                    self.window.wr_ptr = written_border;
                    for (self.filters.items[idx..]) |*rem_flt| {
                        if (rem_flt.filter_type != .none) rem_flt.next_window = false;
                    }
                    not_all_filters = true;
                    break;
                }
            }
        }

        // Compact processed filters
        var write_idx: usize = 0;
        for (self.filters.items) |flt| {
            if (flt.filter_type != .none) {
                self.filters.items[write_idx] = flt;
                write_idx += 1;
            }
        }
        self.filters.shrinkRetainingCapacity(write_idx);

        if (!not_all_filters) {
            try self.writeWindowArea(written_border, self.window.unp_ptr, sink);
            self.window.wr_ptr = self.window.unp_ptr;
        }

        var next_border = self.window.wrapUp(self.window.unp_ptr + @min(self.window.max_win_size, unpack_max_write));
        if (next_border == self.window.unp_ptr or
            (self.window.wr_ptr != self.window.unp_ptr and
            self.window.distanceMod(self.window.wr_ptr, self.window.unp_ptr) <
            self.window.distanceMod(next_border, self.window.unp_ptr)))
        {
            next_border = self.window.wr_ptr;
        }
        self.window.write_border = next_border;
    }

    fn writeWindowArea(self: *Unpack50, start_ptr: usize, end_ptr: usize, sink: OutputSink) UnpackError!void {
        if (end_ptr == start_ptr) return;
        if (end_ptr < start_ptr) {
            try self.writeDataCapped(self.window.buf[start_ptr..self.window.max_win_size], sink);
            try self.writeDataCapped(self.window.buf[0..end_ptr], sink);
        } else {
            try self.writeDataCapped(self.window.buf[start_ptr..end_ptr], sink);
        }
    }

    fn writeDataCapped(self: *Unpack50, data: []const u8, sink: OutputSink) UnpackError!void {
        if (data.len == 0) return;
        if (self.unp_size_unknown) {
            try sink.write(data);
            self.written_file_size += data.len;
            return;
        }
        if (self.written_file_size >= self.dest_unp_size) return;
        const left = self.dest_unp_size - self.written_file_size;
        const to_write: usize = @intCast(@min(@as(u64, data.len), left));
        if (to_write > 0) {
            try sink.write(data[0..to_write]);
        }
        self.written_file_size += data.len;
    }

    /// Applies one of the 4 RAR 5.0 byte filters (`unpack50.cpp:422-507`).
    fn applyFilter(self: *Unpack50, data: []u8, flt: UnpackFilter) UnpackError!?[]const u8 {
        switch (flt.filter_type) {
            .e8, .e8e9 => {
                const file_offset: u32 = @truncate(self.written_file_size);
                const file_size: u32 = 0x0100_0000;
                const cmp_byte2: u8 = if (flt.filter_type == .e8e9) 0xe9 else 0xe8;

                var cur_pos: usize = 0;
                while (cur_pos + 4 < data.len) {
                    const cur_byte = data[cur_pos];
                    cur_pos += 1;
                    if (cur_byte == 0xe8 or cur_byte == cmp_byte2) {
                        const offset: u32 = (@as(u32, @truncate(cur_pos)) +% file_offset) % file_size;
                        const addr: u32 = std.mem.readInt(u32, data[cur_pos..][0..4], .little);
                        if ((addr & 0x8000_0000) != 0) {
                            if (((addr +% offset) & 0x8000_0000) == 0) {
                                std.mem.writeInt(u32, data[cur_pos..][0..4], addr +% file_size, .little);
                            }
                        } else {
                            if (((addr -% file_size) & 0x8000_0000) != 0) {
                                std.mem.writeInt(u32, data[cur_pos..][0..4], addr -% offset, .little);
                            }
                        }
                        cur_pos += 4;
                    }
                }
                return data;
            },
            .arm => {
                const file_offset: u32 = @truncate(self.written_file_size);
                var cur_pos: usize = 0;
                while (cur_pos + 3 < data.len) : (cur_pos += 4) {
                    if (data[cur_pos + 3] == 0xeb) {
                        var offset: u32 = @as(u32, data[cur_pos]) |
                            (@as(u32, data[cur_pos + 1]) << 8) |
                            (@as(u32, data[cur_pos + 2]) << 16);
                        offset -%= (file_offset +% @as(u32, @truncate(cur_pos))) / 4;
                        data[cur_pos] = @truncate(offset);
                        data[cur_pos + 1] = @truncate(offset >> 8);
                        data[cur_pos + 2] = @truncate(offset >> 16);
                    }
                }
                return data;
            },
            .delta => {
                const channels: usize = flt.channels;
                try self.filter_dst_mem.resize(self.allocator, data.len);
                const dst = self.filter_dst_mem.items;
                var src_pos: usize = 0;
                var ch: usize = 0;
                while (ch < channels) : (ch += 1) {
                    var prev_byte: u8 = 0;
                    var dest_pos: usize = ch;
                    while (dest_pos < data.len) : (dest_pos += channels) {
                        prev_byte -%= data[src_pos];
                        src_pos += 1;
                        dst[dest_pos] = prev_byte;
                    }
                }
                return dst;
            },
            .none => return null,
        }
    }

    fn decompressMT(
        self: *Unpack50,
        source: PackedSource,
        sink: OutputSink,
    ) UnpackError!void {
        const worker_limit: usize = @intCast(std.math.clamp(self.threads, 2, max_mt_threads));

        var mt_buf: std.ArrayList(u8) = .empty;
        defer mt_buf.deinit(self.allocator);

        var jobs: [max_mt_threads]BlockJob = undefined;
        for (&jobs) |*j| {
            j.* = .{ .allocator = self.allocator };
        }
        defer {
            for (&jobs) |*j| {
                j.tokens.deinit(self.allocator);
            }
        }

        var cursor: usize = 0;
        var eof = false;
        var file_done = false;
        var read_chunk: [32 * 1024]u8 = undefined;

        while (!file_done) {
            // Compact consumed prefix and top up batch buffer
            if (cursor > 0) {
                const rem = mt_buf.items.len - cursor;
                if (rem > 0) {
                    std.mem.copyForwards(u8, mt_buf.items[0..rem], mt_buf.items[cursor..]);
                }
                mt_buf.shrinkRetainingCapacity(rem);
                cursor = 0;
            }
            while (!eof and mt_buf.items.len < max_mt_batch_buf) {
                const want = @min(read_chunk.len, max_mt_batch_buf - mt_buf.items.len);
                const got = try source.read(read_chunk[0..want]);
                if (got == 0) {
                    eof = true;
                    break;
                }
                try mt_buf.appendSlice(self.allocator, read_chunk[0..got]);
            }

            if (cursor >= mt_buf.items.len) break;

            // Scan a batch of consecutive complete blocks <= max_mt_block_size
            var batch_len: usize = 0;
            var scan_pos: usize = cursor;
            var batch_has_new_tables = false;
            var fallback_single = false;

            while (batch_len < worker_limit and scan_pos < mt_buf.items.len) {
                if (mt_buf.items.len - scan_pos < 3) {
                    if (batch_len == 0) fallback_single = true;
                    break;
                }
                const parsed = parseBlockHeaderSlice(mt_buf.items[scan_pos..]) catch |err| {
                    if (batch_len == 0) return err;
                    break;
                };
                const blk_size: usize = @intCast(parsed.header.block_size);
                const total_blk_bytes = parsed.header_size + blk_size;

                if (blk_size > max_mt_block_size or scan_pos + total_blk_bytes > mt_buf.items.len) {
                    if (batch_len == 0) fallback_single = true;
                    break;
                }

                // If a block reuses tables from an earlier block in THIS batch that hasn't
                // been parsed yet, stop scanning so the earlier batch runs and updates `self.tables`.
                if (!parsed.header.table_present) {
                    if (batch_has_new_tables) break;
                    if (!self.tables_read) return error.InvalidHuffmanTable;
                }

                const job = &jobs[batch_len];
                job.tokens.clearRetainingCapacity();
                job.block_data = mt_buf.items[scan_pos + parsed.header_size .. scan_pos + total_blk_bytes];
                job.header = parsed.header;
                job.extra_dist = self.extra_dist;
                job.err = null;
                if (!parsed.header.table_present) {
                    job.tables = self.tables;
                }
                if (parsed.header.table_present) {
                    batch_has_new_tables = true;
                }

                batch_len += 1;
                scan_pos += total_blk_bytes;
                if (parsed.header.last_block_in_file) break;
            }

            if (fallback_single) {
                var prefixed = PrefixedSource{
                    .prefix = mt_buf.items[cursor..],
                    .inner = source,
                };
                return self.decompressSingle(prefixed.source(), sink);
            }
            if (batch_len == 0) break;

            // Execute batch: jobs[1..batch_len] on worker threads, jobs[0] on current thread
            var spawned: [max_mt_threads]?std.Thread = @splat(null);
            defer {
                for (spawned) |t_opt| {
                    if (t_opt) |t| t.join();
                }
            }

            var j: usize = 1;
            while (j < batch_len) : (j += 1) {
                spawned[j] = std.Thread.spawn(.{}, workerDecodeJob, .{&jobs[j]}) catch null;
                if (spawned[j] == null) {
                    workerDecodeJob(&jobs[j]);
                }
            }
            workerDecodeJob(&jobs[0]);

            j = 1;
            while (j < batch_len) : (j += 1) {
                if (spawned[j]) |t| {
                    t.join();
                    spawned[j] = null;
                }
            }

            // Validate and replay decoded tokens in strict block order
            var k: usize = 0;
            while (k < batch_len) : (k += 1) {
                if (jobs[k].err) |e| return e;
                if (jobs[k].header.table_present) {
                    self.tables = jobs[k].tables;
                    self.tables_read = true;
                }
                const keep_going = try self.replayTokens(jobs[k].tokens.items, sink);
                if (!keep_going) return;
                if (jobs[k].header.last_block_in_file) {
                    file_done = true;
                }
            }

            cursor = scan_pos;
        }

        try self.flushWindowBuf(sink);
    }

    fn replayTokens(
        self: *Unpack50,
        tokens: []const DecodedToken,
        sink: OutputSink,
    ) UnpackError!bool {
        for (tokens) |tok| {
            self.window.unp_ptr = self.window.wrapUp(self.window.unp_ptr);
            if (self.window.prev_ptr > self.window.unp_ptr) {
                self.window.first_win_done = true;
            }
            self.window.prev_ptr = self.window.unp_ptr;

            if (self.window.write_border != self.window.unp_ptr and
                self.window.distanceMod(self.window.write_border, self.window.unp_ptr) <= max_inc_lz_match)
            {
                try self.flushWindowBuf(sink);
                if (!self.unp_size_unknown and self.written_file_size > self.dest_unp_size) {
                    return false;
                }
            }

            switch (tok) {
                .literal => |b| {
                    self.window.putByte(b);
                },
                .match => |m| {
                    self.insertOldDist(m.distance);
                    self.last_length = m.length;
                    self.window.copyString(m.length, m.distance);
                },
                .rep => |r| {
                    const dist_num: usize = r.dist_num;
                    const distance = self.old_dist[dist_num];
                    var idx: usize = dist_num;
                    while (idx > 0) : (idx -= 1) {
                        self.old_dist[idx] = self.old_dist[idx - 1];
                    }
                    self.old_dist[0] = distance;
                    self.last_length = r.length;
                    self.window.copyString(r.length, distance);
                },
                .full_rep => {
                    if (self.last_length != 0) {
                        self.window.copyString(self.last_length, self.old_dist[0]);
                    }
                },
                .filter => |flt| {
                    try self.addFilter(flt, sink);
                },
            }
        }
        return true;
    }
};

const PrefixedSource = struct {
    prefix: []const u8,
    pos: usize = 0,
    inner: PackedSource,

    fn source(self: *PrefixedSource) PackedSource {
        return .{ .ctx = self, .readFn = readErased };
    }

    fn readErased(ctx: *anyopaque, dst: []u8) anyerror!usize {
        const self: *PrefixedSource = @ptrCast(@alignCast(ctx));
        if (self.pos < self.prefix.len) {
            const n = @min(dst.len, self.prefix.len - self.pos);
            @memcpy(dst[0..n], self.prefix[self.pos .. self.pos + n]);
            self.pos += n;
            return n;
        }
        return self.inner.read(dst);
    }
};

const DecodedToken = union(enum) {
    literal: u8,
    match: struct { length: usize, distance: usize },
    rep: struct { dist_num: u2, length: usize },
    full_rep: void,
    filter: UnpackFilter,
};

const BlockJob = struct {
    allocator: Allocator,
    block_data: []const u8 = &.{},
    header: BlockHeader = .{},
    tables: BlockTables = .{},
    extra_dist: bool = false,
    tokens: std.ArrayList(DecodedToken) = .empty,
    err: ?UnpackError = null,
};

fn workerDecodeJob(job: *BlockJob) void {
    decodeBlockToTokens(
        job.allocator,
        job.block_data,
        job.header,
        &job.tables,
        job.extra_dist,
        &job.tokens,
    ) catch |e| {
        job.err = e;
    };
}

fn parseBlockHeaderSlice(data: []const u8) UnpackError!struct { header: BlockHeader, header_size: usize } {
    if (data.len < 3) return error.UnexpectedEndOfPackedData;
    const block_flags = data[0];
    const byte_count: usize = ((block_flags >> 3) & 3) + 1;
    if (byte_count == 4) return error.InvalidBlockHeader;
    const header_size = 2 + byte_count;
    if (data.len < header_size) return error.UnexpectedEndOfPackedData;

    const block_bit_size: u8 = (block_flags & 7) + 1;
    const saved_checksum = data[1];

    var block_size: u32 = 0;
    var i: usize = 0;
    while (i < byte_count) : (i += 1) {
        const b: u32 = data[2 + i];
        const shift: u5 = @intCast(i * 8);
        block_size |= b << shift;
    }

    const expected_checksum: u8 = 0x5a ^
        block_flags ^
        @as(u8, @truncate(block_size)) ^
        @as(u8, @truncate(block_size >> 8)) ^
        @as(u8, @truncate(block_size >> 16));
    if (expected_checksum != saved_checksum) return error.InvalidBlockHeader;

    return .{
        .header = .{
            .block_size = @intCast(block_size),
            .block_bit_size = block_bit_size,
            .block_start = 0,
            .last_block_in_file = (block_flags & 0x40) != 0,
            .table_present = (block_flags & 0x80) != 0,
        },
        .header_size = header_size,
    };
}

inline fn slotToLengthBr(br: *BitReader, slot: u32) usize {
    var length: usize = 2;
    var l_bits: u5 = 0;
    if (slot < 8) {
        length += slot;
    } else {
        l_bits = @intCast((slot / 4) - 1);
        length += @as(usize, 4 | (slot & 3)) << l_bits;
    }
    if (l_bits > 0) {
        const rshift: u4 = @intCast(@as(u5, 16) - l_bits);
        length += br.getBits16() >> rshift;
        br.addBits(l_bits);
    }
    return length;
}

fn readTablesFromBr(br: *BitReader, tables: *BlockTables, extra_dist: bool) UnpackError!void {
    var bit_length: [huffman.bc]u8 = @splat(0);
    var i: usize = 0;
    while (i < huffman.bc) {
        const len_val: u8 = @truncate(br.getBits16() >> 12);
        br.addBits(4);
        if (len_val == 15) {
            const zero_count: usize = br.getBits16() >> 12;
            br.addBits(4);
            if (zero_count == 0) {
                bit_length[i] = 15;
                i += 1;
            } else {
                var rem = zero_count + 2;
                while (rem > 0 and i < huffman.bc) : (rem -= 1) {
                    bit_length[i] = 0;
                    i += 1;
                }
            }
        } else {
            bit_length[i] = len_val;
            i += 1;
        }
    }

    tables.bd.build(&bit_length);

    var table: [huffman.huff_table_size_ext]u8 = @splat(0);
    const table_size: usize = if (extra_dist) huffman.huff_table_size_ext else huffman.huff_table_size_base;
    i = 0;
    while (i < table_size) {
        if (br.in_addr > br.buf.len) return error.InvalidHuffmanTable;
        const num = tables.bd.decode(br);
        if (num < 16) {
            table[i] = @truncate(num);
            i += 1;
        } else if (num < 18) {
            if (i == 0) return error.InvalidHuffmanTable;
            var n: usize = undefined;
            if (num == 16) {
                n = (br.getBits16() >> 13) + 3;
                br.addBits(3);
            } else {
                n = (br.getBits16() >> 9) + 11;
                br.addBits(7);
            }
            const prev = table[i - 1];
            while (n > 0 and i < table_size) : (n -= 1) {
                table[i] = prev;
                i += 1;
            }
        } else {
            var n: usize = undefined;
            if (num == 18) {
                n = (br.getBits16() >> 13) + 3;
                br.addBits(3);
            } else {
                n = (br.getBits16() >> 9) + 11;
                br.addBits(7);
            }
            while (n > 0 and i < table_size) : (n -= 1) {
                table[i] = 0;
                i += 1;
            }
        }
    }

    if (br.in_addr > br.buf.len) return error.InvalidHuffmanTable;

    const d_codes: usize = if (extra_dist) huffman.dcx else huffman.dcb;
    tables.ld.build(table[0..huffman.nc]);
    tables.dd.build(table[huffman.nc .. huffman.nc + d_codes]);
    tables.ldd.build(table[huffman.nc + d_codes .. huffman.nc + d_codes + huffman.ldc]);
    tables.rd.build(table[huffman.nc + d_codes + huffman.ldc .. table_size]);
}

fn readFilterDataFromBr(br: *BitReader) u32 {
    const byte_count: usize = (br.getBits16() >> 14) + 1;
    br.addBits(2);
    var data: u32 = 0;
    var i: usize = 0;
    while (i < byte_count) : (i += 1) {
        const b: u32 = br.getBits16() >> 8;
        br.addBits(8);
        const shift: u5 = @intCast(i * 8);
        data |= b << shift;
    }
    return data;
}

fn readFilterFromBr(br: *BitReader) UnpackFilter {
    const block_start = readFilterDataFromBr(br);
    var block_length: usize = readFilterDataFromBr(br);
    if (block_length > max_filter_block_size) block_length = 0;

    const raw_type: u3 = @truncate(br.getBits16() >> 13);
    br.addBits(3);
    const flt_type: FilterType = switch (raw_type) {
        0 => .delta,
        1 => .e8,
        2 => .e8e9,
        3 => .arm,
        else => .none,
    };

    var channels: u8 = 1;
    if (flt_type == .delta) {
        channels = @intCast((br.getBits16() >> 11) + 1);
        br.addBits(5);
    }

    return .{
        .filter_type = flt_type,
        .block_start = block_start,
        .block_length = block_length,
        .channels = channels,
    };
}

fn decodeBlockToTokens(
    allocator: Allocator,
    block_data: []const u8,
    bh: BlockHeader,
    tables: *BlockTables,
    extra_dist: bool,
    out_tokens: *std.ArrayList(DecodedToken),
) UnpackError!void {
    if (block_data.len == 0) return;

    var br = BitReader.init(block_data);
    if (bh.table_present) {
        try readTablesFromBr(&br, tables, extra_dist);
    }

    const end_byte: usize = block_data.len - 1;
    while (true) {
        if (br.in_addr > end_byte or (br.in_addr == end_byte and br.in_bit >= bh.block_bit_size)) {
            break;
        }

        const main_slot = tables.ld.decode(&br);
        if (main_slot < 256) {
            try out_tokens.append(allocator, .{ .literal = @truncate(main_slot) });
            continue;
        }

        if (main_slot >= 262) {
            var length = slotToLengthBr(&br, main_slot - 262);
            const dist_slot = tables.dd.decode(&br);

            var distance: usize = 1;
            var d_bits: u6 = 0;
            if (dist_slot < 4) {
                distance += dist_slot;
            } else {
                d_bits = @intCast((dist_slot / 2) - 1);
                const base: usize = @as(usize, 2 | (dist_slot & 1));
                if (d_bits >= @bitSizeOf(usize)) {
                    distance = std.math.maxInt(usize);
                } else {
                    distance +|= base << @intCast(d_bits);
                }
            }

            if (d_bits > 0) {
                if (d_bits >= 4) {
                    if (d_bits > 4) {
                        const extra_bits: u6 = d_bits - 4;
                        const raw_hi: u64 = if (d_bits > 36) blk: {
                            const rshift: u6 = @intCast(@as(u7, 68) - d_bits);
                            break :blk br.getBits64() >> rshift;
                        } else blk: {
                            const rshift: u5 = @intCast(36 - d_bits);
                            break :blk @as(u64, br.getBits32() >> rshift);
                        };
                        br.addBits(extra_bits);
                        const shifted = raw_hi << 4;
                        if (shifted > std.math.maxInt(usize)) {
                            distance = std.math.maxInt(usize);
                        } else {
                            distance +|= @intCast(shifted);
                        }
                    }
                    const low_dist = tables.ldd.decode(&br);
                    distance +|= low_dist;

                    if (@sizeOf(usize) == 4 and d_bits >= 30) {
                        distance = std.math.maxInt(usize);
                    }
                } else {
                    const rshift: u4 = @intCast(16 - d_bits);
                    distance +|= br.getBits16() >> rshift;
                    br.addBits(d_bits);
                }
            }

            if (distance > 0x100) {
                length += 1;
                if (distance > 0x2000) {
                    length += 1;
                    if (distance > 0x4_0000) {
                        length += 1;
                    }
                }
            }

            try out_tokens.append(allocator, .{ .match = .{ .length = length, .distance = distance } });
            continue;
        }

        if (main_slot == 256) {
            const flt = readFilterFromBr(&br);
            try out_tokens.append(allocator, .{ .filter = flt });
            continue;
        }

        if (main_slot == 257) {
            try out_tokens.append(allocator, .full_rep);
            continue;
        }

        const dist_num: u2 = @intCast(main_slot - 258);
        const len_slot = tables.rd.decode(&br);
        const length = slotToLengthBr(&br, len_slot);
        try out_tokens.append(allocator, .{ .rep = .{ .dist_num = dist_num, .length = length } });
    }
}

// --- Unit Test Helpers (BitWriter for synthetic RAR5 LZ / Filter / Solid streams) ---

const TestBitWriter = struct {
    allocator: Allocator,
    bytes: std.ArrayList(u8) = .empty,
    cur_byte: u8 = 0,
    bit_count: u4 = 0,

    fn deinit(self: *TestBitWriter) void {
        self.bytes.deinit(self.allocator);
    }

    fn writeBits(self: *TestBitWriter, val: u32, count: u6) !void {
        var rem: u6 = count;
        while (rem > 0) {
            rem -= 1;
            const shift: u5 = @intCast(rem);
            const bit: u8 = @truncate((val >> shift) & 1);
            self.cur_byte = (self.cur_byte << 1) | bit;
            self.bit_count += 1;
            if (self.bit_count == 8) {
                try self.bytes.append(self.allocator, self.cur_byte);
                self.cur_byte = 0;
                self.bit_count = 0;
            }
        }
    }

    fn finish(self: *TestBitWriter) !struct { data: []const u8, last_bit_size: u8 } {
        if (self.bit_count == 0) {
            return .{ .data = self.bytes.items, .last_bit_size = 8 };
        }
        const used: u8 = @intCast(self.bit_count);
        const pad_shift: u3 = @intCast(8 - self.bit_count);
        try self.bytes.append(self.allocator, self.cur_byte << pad_shift);
        self.cur_byte = 0;
        self.bit_count = 0;
        return .{ .data = self.bytes.items, .last_bit_size = used };
    }
};

fn wrapRar5Block(allocator: Allocator, body: []const u8, last_bit_size: u8, last_block: bool, table_present: bool) ![]u8 {
    // 2-byte block size (byte_count = 2 -> (1 << 3))
    const flags: u8 = (last_bit_size - 1) | (1 << 3) |
        (if (last_block) @as(u8, 0x40) else 0) |
        (if (table_present) @as(u8, 0x80) else 0);
    const sz: u32 = @intCast(body.len);
    const csum: u8 = 0x5a ^ flags ^ @as(u8, @truncate(sz)) ^ @as(u8, @truncate(sz >> 8));
    var out = try allocator.alloc(u8, 4 + body.len);
    out[0] = flags;
    out[1] = csum;
    out[2] = @truncate(sz);
    out[3] = @truncate(sz >> 8);
    @memcpy(out[4..], body);
    return out;
}

const SliceSource = struct {
    data: []const u8,
    pos: usize = 0,

    fn readFn(ctx: *anyopaque, dst: []u8) anyerror!usize {
        const self: *SliceSource = @ptrCast(@alignCast(ctx));
        const rem = self.data.len - self.pos;
        const n = @min(rem, dst.len);
        @memcpy(dst[0..n], self.data[self.pos .. self.pos + n]);
        self.pos += n;
        return n;
    }

    fn source(self: *SliceSource) PackedSource {
        return .{ .ctx = self, .readFn = readFn };
    }
};

const ListSink = struct {
    allocator: Allocator,
    list: std.ArrayList(u8) = .empty,

    fn deinit(self: *ListSink) void {
        self.list.deinit(self.allocator);
    }

    fn writeFn(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *ListSink = @ptrCast(@alignCast(ctx));
        try self.list.appendSlice(self.allocator, data);
    }

    fn sink(self: *ListSink) OutputSink {
        return .{ .ctx = self, .writeFn = writeFn };
    }
};

test "Unpack50 LZ literals, matches, rep0/rep1, and solid window continuity" {
    // Build a simple RAR5 Huffman table where:
    //   BD: sym 0 (len 0) = 1 bit (0), sym 2 (len 2) = 2 bits (10), sym 19 (zero run 11+7bits) = 2 bits (11)
    //   LD: sym 'A'(65)=len 2 (00), sym 'B'(66)=len 2 (01), sym 257(rep last)=len 2 (10), sym 262(len=2)=len 2 (11)
    //   DD: sym 0 (dist=1)=len 2 (00), sym 1 (dist=2)=len 2 (01), sym 2 (dist=3)=len 2 (10), sym 3 (dist=4)=len 2 (11)
    //   LDD: all 0, RD: all 0
    var bw = TestBitWriter{ .allocator = testing.allocator };
    defer bw.deinit();

    // 1. Write BC (20) 4-bit lengths for BD: sym0=1, sym1=0, sym2=2, sym3..18=0, sym19=2
    const bd_lens = [20]u4{ 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    for (bd_lens) |l| try bw.writeBits(l, 4);

    // 2. Write 430 symbol lengths (NC=306 + DCB=64 + LDC=16 + RC=44) using BD:
    //    65 zeros: sym19 (11) + (65-11=54) in 7 bits
    try bw.writeBits(0b11, 2);
    try bw.writeBits(65 - 11, 7);
    //    sym 65 ('A') -> len 2 (10), sym 66 ('B') -> len 2 (10)
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b10, 2);
    //    67..256 = 190 zeros -> 138 (11 + 127) + 52 (11 + 41)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(127, 7);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(52 - 11, 7);
    //    sym 257 (rep last) -> len 2 (10)
    try bw.writeBits(0b10, 2);
    //    258..261 = 4 zeros -> four '0' bits
    try bw.writeBits(0, 4);
    //    sym 262 (match len 2) -> len 2 (10)
    try bw.writeBits(0b10, 2);
    //    263..305 = 43 zeros -> sym19 (11) + (43-11=32)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(43 - 11, 7);
    //    DD[0..3] = len 2 each (10 x 4)
    try bw.writeBits(0b10_10_10_10, 8);
    //    Remaining 60 + 16 + 44 = 120 zeros -> sym19 (11) + (120-11=109)
    try bw.writeBits(0b11, 2);
    try bw.writeBits(120 - 11, 7);

    // 3. Emit LZ tokens for File 1:
    //    'A' (00), 'B' (01), match len=2 dist=2 (11 + 01) -> "ABAB", rep-last (10) -> "ABABAB"
    try bw.writeBits(0b00, 2); // 'A'
    try bw.writeBits(0b01, 2); // 'B'
    try bw.writeBits(0b11, 2); // match slot 262 (len=2)
    try bw.writeBits(0b01, 2); // dist slot 1 (dist=2)
    try bw.writeBits(0b10, 2); // slot 257 (repeat last len=2, dist=2)

    const fin1 = try bw.finish();
    const blk1 = try wrapRar5Block(testing.allocator, fin1.data, fin1.last_bit_size, true, true);
    defer testing.allocator.free(blk1);

    var unp = Unpack50.init(testing.allocator);
    defer unp.deinit();

    var src1 = SliceSource{ .data = blk1 };
    var sink1 = ListSink{ .allocator = testing.allocator };
    defer sink1.deinit();

    try unp.decompress(src1.source(), sink1.sink(), 256 * 1024, 512 * 1024, 6, false, 50, false);
    try testing.expectEqualStrings("ABABAB", sink1.list.items);

    // File 2 (SOLID = true, table_present = false): reuses tables, window, and last_length/old_dist[0]!
    // Emit rep-last (10 -> "AB") + match len=2 dist=4 (11 + 11 -> "AB") = "ABAB"
    var bw2 = TestBitWriter{ .allocator = testing.allocator };
    defer bw2.deinit();
    try bw2.writeBits(0b10, 2); // rep last (len=2, dist=2) -> reads "AB" from File 1's solid window!
    try bw2.writeBits(0b11, 2); // match len=2
    try bw2.writeBits(0b11, 2); // dist=4 -> reads "AB" from File 1's solid window!

    const fin2 = try bw2.finish();
    const blk2 = try wrapRar5Block(testing.allocator, fin2.data, fin2.last_bit_size, true, false);
    defer testing.allocator.free(blk2);

    var src2 = SliceSource{ .data = blk2 };
    var sink2 = ListSink{ .allocator = testing.allocator };
    defer sink2.deinit();

    try unp.decompress(src2.source(), sink2.sink(), 256 * 1024, 512 * 1024, 4, false, 50, true);
    try testing.expectEqualStrings("ABAB", sink2.list.items);
}

test "Unpack50 RAR5 filters: DELTA (2-channel), E8E9, and ARM" {
    var unp = Unpack50.init(testing.allocator);
    defer unp.deinit();

    // 1. DELTA 2-channel: original [10, 100, 12, 95, 15, 90]
    //    ch0: 10, 12, 15 -> deltas (prev - cur): 0-10=-10(246), 10-12=-2(254), 12-15=-3(253)
    //    ch1: 100, 95, 90 -> deltas: 0-100=-100(156), 100-95=5, 95-90=5
    var delta_in = [_]u8{ 246, 254, 253, 156, 5, 5 };
    const delta_out = (try unp.applyFilter(&delta_in, .{ .filter_type = .delta, .channels = 2 })).?;
    try testing.expectEqualSlices(u8, &.{ 10, 100, 12, 95, 15, 90 }, delta_out);

    // 2. E8E9: opcode 0xE8 at pos 0 -> cur_pos becomes 1, offset = 1.
    //    If encoded abs addr = 0x0000_0101 (< 0x0100_0000), decoded rel = 0x0101 - 1 = 0x0100.
    unp.written_file_size = 0;
    var e8_in = [_]u8{ 0xe8, 0x01, 0x01, 0x00, 0x00, 0x90 };
    const e8_out = (try unp.applyFilter(&e8_in, .{ .filter_type = .e8e9 })).?;
    try testing.expectEqual(@as(u32, 0x0000_0100), std.mem.readInt(u32, e8_out[1..5], .little));

    // 3. ARM BL (0xEB at byte 3): at written_file_size=16, cur_pos=0 -> (16+0)/4 = 4 subtracted from 24-bit imm
    unp.written_file_size = 16;
    var arm_in = [_]u8{ 0x0a, 0x00, 0x00, 0xeb };
    const arm_out = (try unp.applyFilter(&arm_in, .{ .filter_type = .arm })).?;
    try testing.expectEqualSlices(u8, &.{ 0x06, 0x00, 0x00, 0xeb }, arm_out);
}

test "Unpack50 multithreaded multi-block decode matches single-threaded output" {
    // Build a 3-block RAR5 LZ stream:
    //   Block 1 (table_present=true, last=false): "ABABAB"
    //   Block 2 (table_present=true, last=false): "ABABAB" (independent, decoded in parallel!)
    //   Block 3 (table_present=false, last=true): "ABAB"   (reuses Block 2 tables + window!)
    var bw = TestBitWriter{ .allocator = testing.allocator };
    defer bw.deinit();

    try bw.writeBits(1, 4); // sym 0 len 1
    try bw.writeBits(0, 4); // sym 1
    try bw.writeBits(2, 4); // sym 2 len 2
    try bw.writeBits(15, 4);
    try bw.writeBits(14, 4); // 16 zeros (sym 3..18)
    try bw.writeBits(2, 4); // sym 19 len 2

    try bw.writeBits(0b11, 2);
    try bw.writeBits(65 - 11, 7);
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(127, 7);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(52 - 11, 7);
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0, 4);
    try bw.writeBits(0b10, 2);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(43 - 11, 7);
    try bw.writeBits(0b10_10_10_10, 8);
    try bw.writeBits(0b11, 2);
    try bw.writeBits(120 - 11, 7);

    try bw.writeBits(0b00, 2); // 'A'
    try bw.writeBits(0b01, 2); // 'B'
    try bw.writeBits(0b11, 2); // match len=2
    try bw.writeBits(0b01, 2); // dist=2
    try bw.writeBits(0b10, 2); // rep-last -> "ABABAB"
    const fin_tbl = try bw.finish();

    const blk1 = try wrapRar5Block(testing.allocator, fin_tbl.data, fin_tbl.last_bit_size, false, true);
    defer testing.allocator.free(blk1);
    const blk2 = try wrapRar5Block(testing.allocator, fin_tbl.data, fin_tbl.last_bit_size, false, true);
    defer testing.allocator.free(blk2);

    var bw3 = TestBitWriter{ .allocator = testing.allocator };
    defer bw3.deinit();
    try bw3.writeBits(0b10, 2); // rep-last ("AB")
    try bw3.writeBits(0b11, 2); // match len=2
    try bw3.writeBits(0b11, 2); // dist=4 ("AB")
    const fin3 = try bw3.finish();
    const blk3 = try wrapRar5Block(testing.allocator, fin3.data, fin3.last_bit_size, true, false);
    defer testing.allocator.free(blk3);

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(testing.allocator);
    try combined.appendSlice(testing.allocator, blk1);
    try combined.appendSlice(testing.allocator, blk2);
    try combined.appendSlice(testing.allocator, blk3);

    // Single-threaded reference
    var unp_st = Unpack50.init(testing.allocator);
    defer unp_st.deinit();
    var src_st = SliceSource{ .data = combined.items };
    var sink_st = ListSink{ .allocator = testing.allocator };
    defer sink_st.deinit();
    try unp_st.decompress(src_st.source(), sink_st.sink(), 256 * 1024, 512 * 1024, 16, false, 50, false);

    // Multi-threaded (4 workers)
    var unp_mt = Unpack50.init(testing.allocator);
    defer unp_mt.deinit();
    unp_mt.threads = 4;
    var src_mt = SliceSource{ .data = combined.items };
    var sink_mt = ListSink{ .allocator = testing.allocator };
    defer sink_mt.deinit();
    try unp_mt.decompress(src_mt.source(), sink_mt.sink(), 256 * 1024, 512 * 1024, 16, false, 50, false);

    try testing.expectEqualStrings("ABABABABABABABAB", sink_st.list.items);
    try testing.expectEqualStrings(sink_st.list.items, sink_mt.list.items);
}
