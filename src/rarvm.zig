//! RAR 3.x Virtual Machine standard filter engine (`rarvm.cpp`, `rarvm.hpp`).
//!
//! Matches UnRAR 7.3.2 security architecture: validates XOR checksum and matches
//! the 6 standard RAR 3.x filters by `(length, CRC32)` (`E8`, `E8E9`, `ITANIUM`,
//! `DELTA`, `RGB`, `AUDIO`) with strict memory bounds checks.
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

pub const vm_mem_size: usize = 0x4_0000; // 256 KiB (`VM_MEMSIZE`)
pub const vm_mem_mask: usize = vm_mem_size - 1;
pub const max_delta_channels: u32 = 1024; // `MAX3_UNPACK_CHANNELS`

pub const StandardFilter = enum {
    none,
    e8,
    e8e9,
    itanium,
    rgb,
    audio,
    delta,
};

pub const PreparedProgram = struct {
    filter_type: StandardFilter = .none,
    init_r: [7]u32 = @splat(0),
    filtered_offset: usize = 0,
    filtered_size: usize = 0,
};

pub const RarVM = struct {
    allocator: Allocator,
    mem: []u8 = &.{},
    r: [8]u32 = @splat(0),

    pub fn init(allocator: Allocator) RarVM {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RarVM) void {
        if (self.mem.len > 0) {
            self.allocator.free(self.mem);
            self.mem = &.{};
        }
    }

    pub fn ensureMemory(self: *RarVM) Allocator.Error!void {
        if (self.mem.len == 0) {
            self.mem = try self.allocator.alloc(u8, vm_mem_size + 4);
            @memset(self.mem, 0);
        }
    }

    pub fn setMemory(self: *RarVM, pos: usize, data: []const u8) void {
        if (pos >= vm_mem_size or data.len == 0 or self.mem.len == 0) return;
        const copy_size = @min(data.len, vm_mem_size - pos);
        if (copy_size > 0) {
            std.mem.copyForwards(u8, self.mem[pos .. pos + copy_size], data[0..copy_size]);
        }
    }

    /// Reads a variable-width RARVM bitstream integer (`RarVM::ReadData`, `rarvm.cpp:72-105`).
    pub fn readData(br: *BitReader) u32 {
        const data: u32 = br.getBits16();
        switch (data & 0xc000) {
            0x0000 => {
                br.addBits(6);
                return (data >> 10) & 0x0f;
            },
            0x4000 => {
                if ((data & 0x3c00) == 0) {
                    br.addBits(14);
                    return 0xffff_ff00 | ((data >> 2) & 0xff);
                } else {
                    br.addBits(10);
                    return (data >> 6) & 0xff;
                }
            },
            0x8000 => {
                br.addBits(2);
                const v: u32 = br.getBits16();
                br.addBits(16);
                return v;
            },
            else => {
                br.addBits(2);
                const hi: u32 = br.getBits16();
                br.addBits(16);
                const lo: u32 = br.getBits16();
                br.addBits(16);
                return (hi << 16) | lo;
            },
        }
    }

    /// Validates VM code XOR checksum and identifies standard filters (`rarvm.cpp:39-69`).
    pub fn prepare(code: []const u8) StandardFilter {
        if (code.len == 0) return .none;

        var xor_sum: u8 = 0;
        for (code[1..]) |b| xor_sum ^= b;
        if (xor_sum != code[0]) return .none;

        const std_list = [_]struct { len: usize, crc: u32, kind: StandardFilter }{
            .{ .len = 53, .crc = 0xad57_6887, .kind = .e8 },
            .{ .len = 57, .crc = 0x3cd7_e57e, .kind = .e8e9 },
            .{ .len = 120, .crc = 0x3769_893f, .kind = .itanium },
            .{ .len = 29, .crc = 0x0e06_077d, .kind = .delta },
            .{ .len = 149, .crc = 0x1c2c_5dc8, .kind = .rgb },
            .{ .len = 216, .crc = 0xbc85_e701, .kind = .audio },
        };

        const code_crc = std.hash.Crc32.hash(code);
        for (std_list) |item| {
            if (item.len == code.len and item.crc == code_crc) {
                return item.kind;
            }
        }
        return .none;
    }

    /// Executes a prepared standard filter on `self.mem` and returns the filtered output slice.
    pub fn execute(self: *RarVM, prg: *PreparedProgram) []const u8 {
        for (prg.init_r, 0..) |val, idx| self.r[idx] = val;
        self.r[7] = @intCast(vm_mem_size);

        prg.filtered_offset = 0;
        prg.filtered_size = 0;

        if (prg.filter_type == .none or self.mem.len == 0) return &.{};

        const ok = self.executeStandardFilter(prg.filter_type);
        const block_size: usize = @intCast(prg.init_r[4] & @as(u32, @intCast(vm_mem_mask)));
        prg.filtered_size = block_size;
        const uses_second_half = (prg.filter_type == .delta or prg.filter_type == .rgb or prg.filter_type == .audio);
        prg.filtered_offset = if (uses_second_half and ok and (2 * block_size <= vm_mem_size)) block_size else 0;

        return self.mem[prg.filtered_offset .. prg.filtered_offset + prg.filtered_size];
    }

    fn executeStandardFilter(self: *RarVM, filter_type: StandardFilter) bool {
        switch (filter_type) {
            .e8, .e8e9 => {
                const data_size: usize = self.r[4];
                const file_offset: u32 = self.r[6];
                if (data_size > vm_mem_size or data_size < 4) return false;

                const file_size: u32 = 0x0100_0000;
                const cmp_byte2: u8 = if (filter_type == .e8e9) 0xe9 else 0xe8;
                var cur_pos: usize = 0;
                while (cur_pos < data_size - 4) {
                    const cur_byte = self.mem[cur_pos];
                    cur_pos += 1;
                    if (cur_byte == 0xe8 or cur_byte == cmp_byte2) {
                        const offset: u32 = @as(u32, @truncate(cur_pos)) +% file_offset;
                        const addr: u32 = std.mem.readInt(u32, self.mem[cur_pos..][0..4], .little);
                        if ((addr & 0x8000_0000) != 0) {
                            if (((addr +% offset) & 0x8000_0000) == 0) {
                                std.mem.writeInt(u32, self.mem[cur_pos..][0..4], addr +% file_size, .little);
                            }
                        } else {
                            if (((addr -% file_size) & 0x8000_0000) != 0) {
                                std.mem.writeInt(u32, self.mem[cur_pos..][0..4], addr -% offset, .little);
                            }
                        }
                        cur_pos += 4;
                    }
                }
                return true;
            },
            .itanium => {
                const data_size: usize = self.r[4];
                var file_offset: u32 = self.r[6] >> 4;
                if (data_size > vm_mem_size or data_size < 21) return false;

                const masks = [16]u8{ 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0 };
                var cur_pos: usize = 0;
                while (cur_pos < data_size - 21) : ({
                    cur_pos += 16;
                    file_offset +%= 1;
                }) {
                    const raw_byte: i32 = @as(i32, self.mem[cur_pos] & 0x1f) - 0x10;
                    if (raw_byte >= 0) {
                        const cmd_mask = masks[@intCast(raw_byte)];
                        if (cmd_mask != 0) {
                            var slot: u32 = 0;
                            while (slot <= 2) : (slot += 1) {
                                const slot_bit: u8 = @as(u8, 1) << @intCast(slot);
                                if ((cmd_mask & slot_bit) != 0) {
                                    const start_pos: u32 = slot * 41 + 5;
                                    const op_type = itaniumGetBits(self.mem[cur_pos..], start_pos + 37, 4);
                                    if (op_type == 5) {
                                        const offset = itaniumGetBits(self.mem[cur_pos..], start_pos + 13, 20);
                                        itaniumSetBits(self.mem[cur_pos..], (offset -% file_offset) & 0xf_ffff, start_pos + 13, 20);
                                    }
                                }
                            }
                        }
                    }
                }
                return true;
            },
            .delta => {
                const data_size: usize = self.r[4];
                const channels: usize = self.r[0];
                if (data_size > vm_mem_size / 2 or channels > max_delta_channels or channels == 0) return false;

                var src_pos: usize = 0;
                const border = data_size * 2;
                var ch: usize = 0;
                while (ch < channels) : (ch += 1) {
                    var prev_byte: u8 = 0;
                    var dest_pos: usize = data_size + ch;
                    while (dest_pos < border) : (dest_pos += channels) {
                        prev_byte -%= self.mem[src_pos];
                        src_pos += 1;
                        self.mem[dest_pos] = prev_byte;
                    }
                }
                return true;
            },
            .rgb => {
                const data_size: usize = self.r[4];
                if (data_size > vm_mem_size / 2 or data_size < 3) return false;
                if (self.r[0] < 3) return false;
                const width: usize = self.r[0] - 3;
                const pos_r: usize = self.r[1];
                if (width > data_size or pos_r > 2) return false;

                var src_pos: usize = 0;
                const dest = self.mem[data_size .. data_size * 2];
                const channels: usize = 3;
                var ch: usize = 0;
                while (ch < channels) : (ch += 1) {
                    var prev_byte: i32 = 0;
                    var idx: usize = ch;
                    while (idx < data_size) : (idx += channels) {
                        var predicted: i32 = prev_byte;
                        if (idx >= width + 3) {
                            const upper_idx = idx - width;
                            const upper: i32 = dest[upper_idx];
                            const upper_left: i32 = dest[upper_idx - 3];
                            const p: i32 = prev_byte + upper - upper_left;
                            const pa: u32 = @abs(p - prev_byte);
                            const pb: u32 = @abs(p - upper);
                            const pc: u32 = @abs(p - upper_left);
                            if (pa <= pb and pa <= pc) {
                                predicted = prev_byte;
                            } else if (pb <= pc) {
                                predicted = upper;
                            } else {
                                predicted = upper_left;
                            }
                        }
                        const out_b: u8 = @as(u8, @truncate(@as(u32, @bitCast(predicted)))) -% self.mem[src_pos];
                        src_pos += 1;
                        dest[idx] = out_b;
                        prev_byte = out_b;
                    }
                }

                var idx: usize = pos_r;
                const border = data_size - 2;
                while (idx < border) : (idx += 3) {
                    const g = dest[idx + 1];
                    dest[idx] +%= g;
                    dest[idx + 2] +%= g;
                }
                return true;
            },
            .audio => {
                const data_size: usize = self.r[4];
                const channels: usize = self.r[0];
                if (data_size > vm_mem_size / 2 or channels > 128 or channels == 0) return false;

                var src_pos: usize = 0;
                const dest = self.mem[data_size .. data_size * 2];
                var ch: usize = 0;
                while (ch < channels) : (ch += 1) {
                    var prev_byte: i32 = 0;
                    var prev_delta: i32 = 0;
                    var d1: i32 = 0;
                    var d2: i32 = 0;
                    var d3: i32 = 0;
                    var k1: i32 = 0;
                    var k2: i32 = 0;
                    var k3: i32 = 0;
                    var dif: [7]u32 = @splat(0);

                    var idx: usize = ch;
                    var byte_count: usize = 0;
                    while (idx < data_size) : ({
                        idx += channels;
                        byte_count += 1;
                    }) {
                        d3 = d2;
                        d2 = prev_delta - d1;
                        d1 = prev_delta;

                        const pred_i32: i32 = (8 * prev_byte) +% (k1 *% d1) +% (k2 *% d2) +% (k3 *% d3);
                        var predicted: u32 = (@as(u32, @bitCast(pred_i32)) >> 3) & 0xff;
                        const cur_byte: u8 = self.mem[src_pos];
                        src_pos += 1;

                        predicted -%= cur_byte;
                        const out_b: u8 = @truncate(predicted);
                        dest[idx] = out_b;
                        const delta_u8: u8 = out_b -% @as(u8, @truncate(@as(u32, @bitCast(prev_byte))));
                        prev_delta = @as(i8, @bitCast(delta_u8));
                        prev_byte = out_b;

                        const signed_cur: i32 = @as(i8, @bitCast(cur_byte));
                        const d_scaled: i32 = @bitCast(@as(u32, @bitCast(signed_cur)) << 3);

                        dif[0] +%= @abs(d_scaled);
                        dif[1] +%= @abs(d_scaled -% d1);
                        dif[2] +%= @abs(d_scaled +% d1);
                        dif[3] +%= @abs(d_scaled -% d2);
                        dif[4] +%= @abs(d_scaled +% d2);
                        dif[5] +%= @abs(d_scaled -% d3);
                        dif[6] +%= @abs(d_scaled +% d3);

                        if ((byte_count & 0x1f) == 0) {
                            var min_dif = dif[0];
                            var num_min_dif: usize = 0;
                            dif[0] = 0;
                            var j: usize = 1;
                            while (j < dif.len) : (j += 1) {
                                if (dif[j] < min_dif) {
                                    min_dif = dif[j];
                                    num_min_dif = j;
                                }
                                dif[j] = 0;
                            }
                            switch (num_min_dif) {
                                1 => if (k1 >= -16) {
                                    k1 -= 1;
                                },
                                2 => if (k1 < 16) {
                                    k1 += 1;
                                },
                                3 => if (k2 >= -16) {
                                    k2 -= 1;
                                },
                                4 => if (k2 < 16) {
                                    k2 += 1;
                                },
                                5 => if (k3 >= -16) {
                                    k3 -= 1;
                                },
                                6 => if (k3 < 16) {
                                    k3 += 1;
                                },
                                else => {},
                            }
                        }
                    }
                }
                return true;
            },
            .none => return false,
        }
    }

    fn itaniumGetBits(data: []const u8, bit_pos: u32, bit_count: u5) u32 {
        const addr: usize = bit_pos / 8;
        const bit: u5 = @intCast(bit_pos & 7);
        var field: u32 = @as(u32, data[addr]) |
            (@as(u32, data[addr + 1]) << 8) |
            (@as(u32, data[addr + 2]) << 16) |
            (@as(u32, data[addr + 3]) << 24);
        field >>= bit;
        const mask_shift: u5 = @intCast(32 - @as(u6, bit_count));
        return field & (@as(u32, 0xffff_ffff) >> mask_shift);
    }

    fn itaniumSetBits(data: []u8, bit_field_in: u32, bit_pos: u32, bit_count: u5) void {
        const addr: usize = bit_pos / 8;
        const bit: u5 = @intCast(bit_pos & 7);
        const mask_shift: u5 = @intCast(32 - @as(u6, bit_count));
        var and_mask: u32 = ~((@as(u32, 0xffff_ffff) >> mask_shift) << bit);
        var field: u32 = bit_field_in << bit;
        var i: usize = 0;
        while (i < 4) : (i += 1) {
            data[addr + i] &= @truncate(and_mask);
            data[addr + i] |= @truncate(field);
            and_mask = (and_mask >> 8) | 0xff00_0000;
            field >>= 8;
        }
    }
};

test "RarVM readData variable-width bit encodings" {
    // 00_0101 (6 bits -> 5), 01_10101010 (10 bits -> 0xaa), 10_00010010_00110100 (18 bits -> 0x1234)
    // Bits: 000101 | 0110101010 | 100001001000110100 | 000000
    // Bytes: 00010101 (0x15), 10101010 (0xaa), 10000100 (0x84), 10001101 (0x8d), 00000000 (0x00)
    const raw = [_]u8{ 0x15, 0xaa, 0x84, 0x8d, 0x00 };
    var br = BitReader.init(&raw);
    try testing.expectEqual(@as(u32, 5), RarVM.readData(&br));
    try testing.expectEqual(@as(u32, 0xaa), RarVM.readData(&br));
    try testing.expectEqual(@as(u32, 0x1234), RarVM.readData(&br));
}

test "RarVM DELTA, E8E9, and bad-XOR/bounds safety" {
    var vm = RarVM.init(testing.allocator);
    defer vm.deinit();
    try vm.ensureMemory();

    // Bad XOR checksum must return .none
    try testing.expectEqual(StandardFilter.none, RarVM.prepare(&.{ 0xff, 0x01, 0x02 }));

    // DELTA filter: 2 channels, 6 bytes
    vm.setMemory(0, &.{ 246, 254, 253, 156, 5, 5 });
    var prg = PreparedProgram{
        .filter_type = .delta,
        .init_r = .{ 2, 0, 0, 0, 6, 0, 0 },
    };
    const delta_out = vm.execute(&prg);
    try testing.expectEqualSlices(u8, &.{ 10, 100, 12, 95, 15, 90 }, delta_out);

    // E8E9 filter
    vm.setMemory(0, &.{ 0xe8, 0x01, 0x01, 0x00, 0x00, 0x90 });
    var prg_e8 = PreparedProgram{
        .filter_type = .e8e9,
        .init_r = .{ 0, 0, 0, 0, 6, 0, 0 },
    };
    const e8_out = vm.execute(&prg_e8);
    try testing.expectEqual(@as(u32, 0x0000_0100), std.mem.readInt(u32, e8_out[1..5], .little));
}
