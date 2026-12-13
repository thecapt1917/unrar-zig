//! Bitstream cursor and RAR5 variable-length integer (`vint`) reader.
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

pub const VintResult = struct {
    value: u64,
    len: usize,
};

pub const ReadError = error{
    EndOfBuffer,
    VintOverflow,
};

/// Decodes a RAR 5.0 variable-length unsigned 64-bit integer (7 bits per byte,
/// MSB continuation flag `0x80`, maximum 10 bytes).
pub fn decodeVint(bytes: []const u8) ReadError!VintResult {
    var result: u64 = 0;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        if (i >= bytes.len) return error.EndOfBuffer;
        const b = bytes[i];
        if (i == 9) {
            if (b > 0x01) return error.VintOverflow;
            result |= @as(u64, b) << 63;
            return .{ .value = result, .len = 10 };
        }
        const shift: u6 = @intCast(i * 7);
        result |= @as(u64, b & 0x7f) << shift;
        if ((b & 0x80) == 0) {
            return .{ .value = result, .len = i + 1 };
        }
    }
    return error.VintOverflow;
}

/// Byte-oriented little-endian & `vint` cursor for RAR 3.x / 5.0 headers
/// (replaces `RawRead` from `rawread.cpp`).
pub const RawReader = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn init(data: []const u8) RawReader {
        return .{ .data = data, .pos = 0 };
    }

    pub fn remaining(self: *const RawReader) usize {
        return self.data.len -| self.pos;
    }

    pub fn setPos(self: *RawReader, new_pos: usize) ReadError!void {
        if (new_pos > self.data.len) return error.EndOfBuffer;
        self.pos = new_pos;
    }

    pub fn get1(self: *RawReader) ReadError!u8 {
        if (self.pos >= self.data.len) return error.EndOfBuffer;
        const v = self.data[self.pos];
        self.pos += 1;
        return v;
    }

    pub fn get2(self: *RawReader) ReadError!u16 {
        if (self.remaining() < 2) return error.EndOfBuffer;
        const v = std.mem.readInt(u16, self.data[self.pos..][0..2], .little);
        self.pos += 2;
        return v;
    }

    pub fn get4(self: *RawReader) ReadError!u32 {
        if (self.remaining() < 4) return error.EndOfBuffer;
        const v = std.mem.readInt(u32, self.data[self.pos..][0..4], .little);
        self.pos += 4;
        return v;
    }

    pub fn get8(self: *RawReader) ReadError!u64 {
        if (self.remaining() < 8) return error.EndOfBuffer;
        const v = std.mem.readInt(u64, self.data[self.pos..][0..8], .little);
        self.pos += 8;
        return v;
    }

    pub fn getV(self: *RawReader) ReadError!u64 {
        const res = try decodeVint(self.data[self.pos..]);
        self.pos += res.len;
        return res.value;
    }

    pub fn getBytes(self: *RawReader, len: usize) ReadError![]const u8 {
        if (self.remaining() < len) return error.EndOfBuffer;
        const slice = self.data[self.pos .. self.pos + len];
        self.pos += len;
        return slice;
    }

    pub fn copyBytes(self: *RawReader, dest: []u8) ReadError!void {
        const src = try self.getBytes(dest.len);
        @memcpy(dest, src);
    }

    /// RAR 5.0 header CRC32 computed over `data[4..]` (everything after the 4-byte HeadCRC).
    pub fn crc50(self: *const RawReader) u32 {
        if (self.data.len <= 4) return 0xffff_ffff;
        return std.hash.Crc32.hash(self.data[4..]);
    }

    /// RAR 1.5 / 3.0 16-bit header CRC computed over `data[2..end]`.
    pub fn crc15(self: *const RawReader, processed_only: bool) u16 {
        const end = if (processed_only) self.pos else self.data.len;
        if (end <= 2) return 0;
        const crc = std.hash.Crc32.hash(self.data[2..end]);
        return @truncate(crc);
    }
};

/// MSB-first bit buffer reader for Huffman / LZ / filter bitstreams
/// (replaces `BitInput` from `getbits.hpp`).
pub const BitReader = struct {
    buf: []const u8,
    in_addr: usize = 0,
    in_bit: u3 = 0,

    pub fn init(buf: []const u8) BitReader {
        return .{ .buf = buf, .in_addr = 0, .in_bit = 0 };
    }

    inline fn byteAt(self: *const BitReader, idx: usize) u8 {
        return if (idx < self.buf.len) self.buf[idx] else 0;
    }

    pub fn bitOffset(self: *const BitReader) usize {
        return (self.in_addr << 3) + @as(usize, self.in_bit);
    }

    pub fn eof(self: *const BitReader) bool {
        return self.in_addr >= self.buf.len;
    }

    /// Advance forward by `bits` bits without returning them.
    pub fn addBits(self: *BitReader, bits: usize) void {
        const total = bits + @as(usize, self.in_bit);
        self.in_addr += total >> 3;
        self.in_bit = @truncate(total & 7);
    }

    /// Align cursor to the next byte boundary if currently mid-byte.
    pub fn alignByte(self: *BitReader) void {
        if (self.in_bit != 0) {
            self.in_addr += 1;
            self.in_bit = 0;
        }
    }

    /// Peek 16 bits starting at `(in_addr, in_bit)` in the highest bit positions.
    pub fn getBits16(self: *const BitReader) u16 {
        const b0: u32 = self.byteAt(self.in_addr);
        const b1: u32 = self.byteAt(self.in_addr + 1);
        const b2: u32 = self.byteAt(self.in_addr + 2);
        const field: u32 = (b0 << 16) | (b1 << 8) | b2;
        const shift: u5 = @as(u5, 8) - @as(u5, self.in_bit);
        return @truncate((field >> shift) & 0xffff);
    }

    /// Peek 32 bits starting at `(in_addr, in_bit)` in the highest bit positions.
    pub fn getBits32(self: *const BitReader) u32 {
        const b0: u32 = self.byteAt(self.in_addr);
        const b1: u32 = self.byteAt(self.in_addr + 1);
        const b2: u32 = self.byteAt(self.in_addr + 2);
        const b3: u32 = self.byteAt(self.in_addr + 3);
        const head: u32 = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
        if (self.in_bit == 0) return head;
        const b4: u32 = self.byteAt(self.in_addr + 4);
        const sh_left: u5 = @as(u5, self.in_bit);
        const sh_right: u5 = @as(u5, 8) - @as(u5, self.in_bit);
        return (head << sh_left) | (b4 >> sh_right);
    }

    /// Peek 64 bits starting at `(in_addr, in_bit)` in the highest bit positions.
    pub fn getBits64(self: *const BitReader) u64 {
        var head: u64 = 0;
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            head = (head << 8) | @as(u64, self.byteAt(self.in_addr + i));
        }
        if (self.in_bit == 0) return head;
        const b8: u64 = self.byteAt(self.in_addr + 8);
        const sh_left: u6 = @as(u6, self.in_bit);
        const sh_right: u6 = @as(u6, 8) - @as(u6, self.in_bit);
        return (head << sh_left) | (b8 >> sh_right);
    }

    /// Read and consume `count` bits (`0..32`), returning them right-aligned.
    pub fn readBits(self: *BitReader, count: u6) u32 {
        if (count == 0) return 0;
        const top = self.getBits32();
        self.addBits(count);
        if (count == 32) return top;
        const shift: u5 = @intCast(32 - count);
        return top >> shift;
    }
};

test "decodeVint single, multi-byte, max u64, and overflow" {
    try testing.expectEqual(VintResult{ .value = 0, .len = 1 }, try decodeVint(&.{0x00}));
    try testing.expectEqual(VintResult{ .value = 127, .len = 1 }, try decodeVint(&.{0x7f}));
    try testing.expectEqual(VintResult{ .value = 128, .len = 2 }, try decodeVint(&.{ 0x80, 0x01 }));
    try testing.expectEqual(VintResult{ .value = 300, .len = 2 }, try decodeVint(&.{ 0xac, 0x02 }));
    // Overlong-encoded RAR5 locator reservation (e.g. 0 stored in 3 bytes) is valid in RAR5 headers:
    try testing.expectEqual(VintResult{ .value = 0, .len = 3 }, try decodeVint(&.{ 0x80, 0x80, 0x00 }));

    // Max u64 = 9 bytes of 0xff + 10th byte 0x01
    const max_u64_bytes = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    try testing.expectEqual(
        VintResult{ .value = std.math.maxInt(u64), .len = 10 },
        try decodeVint(&max_u64_bytes),
    );

    // 10th byte > 0x01 or continuing past 10 bytes must fail with VintOverflow
    const overflow_bytes = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02 };
    try testing.expectError(error.VintOverflow, decodeVint(&overflow_bytes));
    const cont_10_bytes = [_]u8{ 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    try testing.expectError(error.VintOverflow, decodeVint(&cont_10_bytes));

    // Truncated vint must fail with EndOfBuffer
    try testing.expectError(error.EndOfBuffer, decodeVint(&.{}));
    try testing.expectError(error.EndOfBuffer, decodeVint(&.{ 0x80, 0x81 }));
}

test "RawReader primitives and RAR5 header CRC32" {
    var buf: [11]u8 = .{ 0, 0, 0, 0, 0x07, 0x01, 0x00, 0xef, 0xbe, 0xad, 0xde };
    const crc = std.hash.Crc32.hash(buf[4..]);
    std.mem.writeInt(u32, buf[0..4], crc, .little);

    var r = RawReader.init(&buf);
    const head_crc = try r.get4();
    try testing.expectEqual(crc, head_crc);
    try testing.expectEqual(crc, r.crc50());
    try testing.expectEqual(@as(u64, 7), try r.getV());
    try testing.expectEqual(@as(u64, 1), try r.getV());
    try testing.expectEqual(@as(u8, 0), try r.get1());
    try testing.expectEqual(@as(u32, 0xdead_beef), try r.get4());
    try testing.expectEqual(@as(usize, 0), r.remaining());
    try testing.expectError(error.EndOfBuffer, r.get1());
}

test "BitReader MSB-first unaligned bit windows" {
    const sample = [_]u8{ 0b1011_0100, 0b1100_0011, 0b0101_1010, 0b1111_0000, 0b0000_1111 };
    var br = BitReader.init(&sample);

    try testing.expectEqual(@as(u16, 0xb4c3), br.getBits16());
    try testing.expectEqual(@as(u32, 0xb4c3_5af0), br.getBits32());
    try testing.expectEqual(@as(u32, 0b101), br.readBits(3));
    try testing.expectEqual(@as(u32, 0b10100_1100), br.readBits(9));
    try testing.expectEqual(@as(usize, 12), br.bitOffset());
    br.alignByte();
    try testing.expectEqual(@as(usize, 16), br.bitOffset());
    try testing.expectEqual(@as(u32, 0x5af0_0f00), br.getBits32());
}
