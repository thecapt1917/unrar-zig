//! Canonical Huffman decode table with quick-lookup LUT (`unpack.cpp`, `unpackinline.cpp`).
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
const BitReader = @import("bit_reader.zig").BitReader;

pub const max_quick_decode_bits: u5 = 9;
pub const quick_table_size: usize = 1 << max_quick_decode_bits; // 512

// RAR 5.0 / 7.0 alphabet sizes (`compress.hpp`)
pub const nc: usize = 306;
pub const dcb: usize = 64;
pub const dcx: usize = 80;
pub const ldc: usize = 16;
pub const rc: usize = 44;
pub const bc: usize = 20;
pub const huff_table_size_base: usize = nc + dcb + rc + ldc; // 430
pub const huff_table_size_ext: usize = nc + dcx + rc + ldc; // 446

// RAR 3.0 alphabet sizes (`compress.hpp`)
pub const nc30: usize = 299;
pub const dc30: usize = 60;
pub const ldc30: usize = 17;
pub const rc30: usize = 28;
pub const bc30: usize = 20;
pub const huff_table_size_30: usize = nc30 + dc30 + rc30 + ldc30; // 404

pub const largest_table_size: usize = nc; // 306

pub const DecodeTable = struct {
    max_num: u32 = 0,
    decode_len: [16]u32 = @splat(0),
    decode_pos: [16]u32 = @splat(0),
    quick_bits: u5 = max_quick_decode_bits,
    quick_len: [quick_table_size]u8 = @splat(1),
    quick_num: [quick_table_size]u16 = @splat(0),
    decode_num: [largest_table_size]u16 = @splat(0),

    /// Builds a canonical Huffman decode table from per-symbol bit lengths (`0..15`).
    /// Exact port of `Unpack::MakeDecodeTables` (`unpack.cpp:246-384`).
    pub fn build(self: *DecodeTable, length_table: []const u8) void {
        const size: usize = @min(length_table.len, largest_table_size);
        self.max_num = @intCast(size);

        var length_count: [16]u32 = @splat(0);
        for (length_table[0..size]) |raw_len| {
            length_count[raw_len & 0x0f] += 1;
        }
        length_count[0] = 0;

        @memset(self.decode_num[0..size], 0);
        self.decode_pos[0] = 0;
        self.decode_len[0] = 0;

        var upper_limit: u32 = 0;
        var bit_len: usize = 1;
        while (bit_len < 16) : (bit_len += 1) {
            upper_limit +%= length_count[bit_len];
            const shift: u5 = @intCast(16 - bit_len);
            const left_aligned: u32 = upper_limit << shift;
            upper_limit *%= 2;
            self.decode_len[bit_len] = left_aligned;
            self.decode_pos[bit_len] = self.decode_pos[bit_len - 1] + length_count[bit_len - 1];
        }

        var copy_pos = self.decode_pos;
        for (length_table[0..size], 0..) |raw_len, sym| {
            const cur_len = raw_len & 0x0f;
            if (cur_len != 0) {
                const pos = copy_pos[cur_len];
                if (pos < size) {
                    self.decode_num[pos] = @intCast(sym);
                }
                copy_pos[cur_len] = pos + 1;
            }
        }

        self.quick_bits = switch (size) {
            nc, nc30, 298 => max_quick_decode_bits,
            else => max_quick_decode_bits - 3,
        };

        const quick_data_size: usize = @as(usize, 1) << self.quick_bits;
        const quick_shift: u5 = @as(u5, 16) - self.quick_bits;
        var cur_bit_len: usize = 1;

        var code: usize = 0;
        while (code < quick_data_size) : (code += 1) {
            const bit_field: u32 = @as(u32, @intCast(code)) << quick_shift;
            while (cur_bit_len < 16 and bit_field >= self.decode_len[cur_bit_len]) {
                cur_bit_len += 1;
            }
            self.quick_len[code] = @intCast(cur_bit_len);

            const dist_raw = bit_field -% self.decode_len[cur_bit_len - 1];
            const dist: u32 = if (cur_bit_len < 16) blk: {
                const rshift: u5 = @intCast(16 - cur_bit_len);
                break :blk dist_raw >> rshift;
            } else 0;

            if (cur_bit_len < 16) {
                const pos = self.decode_pos[cur_bit_len] + dist;
                self.quick_num[code] = if (pos < size) self.decode_num[pos] else 0;
            } else {
                self.quick_num[code] = 0;
            }
        }
    }

    /// Decodes the next symbol from `br` using the quick LUT or slow length scan.
    /// Exact port of `Unpack::DecodeNumber` (`unpackinline.cpp:115-157`).
    pub inline fn decode(self: *const DecodeTable, br: *BitReader) u32 {
        const bit_field: u32 = @as(u32, br.getBits16()) & 0xfffe;

        if (bit_field < self.decode_len[self.quick_bits]) {
            const shift: u5 = @as(u5, 16) - self.quick_bits;
            const code: usize = @intCast(bit_field >> shift);
            br.addBits(self.quick_len[code]);
            return self.quick_num[code];
        }

        var bits: usize = 15;
        var i: usize = @as(usize, self.quick_bits) + 1;
        while (i < 15) : (i += 1) {
            if (bit_field < self.decode_len[i]) {
                bits = i;
                break;
            }
        }

        br.addBits(bits);
        const rshift: u5 = @intCast(16 - bits);
        const dist: u32 = (bit_field -% self.decode_len[bits - 1]) >> rshift;
        var pos: u32 = self.decode_pos[bits] +% dist;
        if (pos >= self.max_num) pos = 0;
        return self.decode_num[pos];
    }
};

test "DecodeTable canonical codes (quick LUT and slow >9-bit path)" {
    // 4 symbols: sym 0 -> len 1 (0), sym 1 -> len 2 (10), sym 2 -> len 3 (110), sym 3 -> len 3 (111)
    var lengths: [16]u8 = @splat(0);
    lengths[0] = 1;
    lengths[1] = 2;
    lengths[2] = 3;
    lengths[3] = 3;

    var tbl = DecodeTable{};
    tbl.build(&lengths);

    // Bitstream: 0 | 10 | 110 | 111 | 0 => 0b0101_1011_1000_0000 = 0x5b, 0x80
    const bits = [_]u8{ 0x5b, 0x80 };
    var br = BitReader.init(&bits);
    try testing.expectEqual(@as(u32, 0), tbl.decode(&br));
    try testing.expectEqual(@as(u32, 1), tbl.decode(&br));
    try testing.expectEqual(@as(u32, 2), tbl.decode(&br));
    try testing.expectEqual(@as(u32, 3), tbl.decode(&br));
    try testing.expectEqual(@as(u32, 0), tbl.decode(&br));

    // Empty all-zero table must not panic on decode
    const empty: [20]u8 = @splat(0);
    var empty_tbl = DecodeTable{};
    empty_tbl.build(&empty);
    var br2 = BitReader.init(&bits);
    try testing.expectEqual(@as(u32, 0), empty_tbl.decode(&br2));
}
