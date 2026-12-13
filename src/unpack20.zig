//! RAR 2.0 / 2.6 (`UnpVer == 20/26`) LZ20 and multi-channel adaptive audio
//! predictor decompressor (`unpack20.cpp`).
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

const max_input_buf_size: usize = 0x8000;
const nc20: usize = 298;
const dc20: usize = 48;
const rc20: usize = 28;
const bc20: usize = 19;
const mc20: usize = 257;

const l_decode = [28]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224 };
const l_bits = [28]u5{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5 };
const d_decode = [48]u32{
    0,      1,      2,      3,      4,      6,      8,      12,
    16,     24,     32,     48,     64,     96,     128,    192,
    256,    384,    512,    768,    1024,   1536,   2048,   3072,
    4096,   6144,   8192,   12288,  16384,  24576,  32768,  49152,
    65536,  98304,  131072, 196608, 262144, 327680, 393216, 458752,
    524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
};
const d_bits = [48]u5{
    0,  0,  0,  0,  1,  1,  2,  2,  3,  3,  4,  4,  5,  5,  6,  6,
    7,  7,  8,  8,  9,  9,  10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
};
const sd_decode = [8]u8{ 0, 4, 8, 16, 32, 64, 128, 192 };
const sd_bits = [8]u5{ 2, 2, 3, 4, 5, 6, 6, 6 };

const AudioVariables = struct {
    k1: i32 = 0,
    k2: i32 = 0,
    k3: i32 = 0,
    k4: i32 = 0,
    k5: i32 = 0,
    d1: i32 = 0,
    d2: i32 = 0,
    d3: i32 = 0,
    d4: i32 = 0,
    last_delta: i32 = 0,
    dif: [11]u32 = @splat(0),
    byte_count: u32 = 0,
    last_char: i32 = 0,
};

pub const Unpack20 = struct {
    allocator: Allocator,
    window: Window,
    in_buf: []u8 = &.{},
    br: BitReader = BitReader.init(&.{}),
    read_top: usize = 0,

    old_dist: [4]usize = @splat(0),
    old_dist_ptr: usize = 0,
    last_dist: usize = 0,
    last_length: usize = 0,

    ld: DecodeTable = .{},
    dd: DecodeTable = .{},
    rd: DecodeTable = .{},
    bd: DecodeTable = .{},
    md: [4]DecodeTable = .{ .{}, .{}, .{}, .{} },
    old_table20: [mc20 * 4]u8 = @splat(0),
    tables_read: bool = false,

    audio_block: bool = false,
    channels: usize = 1,
    cur_channel: usize = 0,
    channel_delta: i32 = 0,
    aud_v: [4]AudioVariables = .{ .{}, .{}, .{}, .{} },

    dest_left: i64 = 0,
    total_dest: u64 = 0,
    written_file_size: u64 = 0,

    pub fn init(allocator: Allocator) Unpack20 {
        return .{
            .allocator = allocator,
            .window = Window.init(allocator),
        };
    }

    pub fn deinit(self: *Unpack20) void {
        self.window.deinit();
        if (self.in_buf.len > 0) {
            self.allocator.free(self.in_buf);
            self.in_buf = &.{};
        }
    }

    pub fn decompress(
        self: *Unpack20,
        source: PackedSource,
        sink: OutputSink,
        win_size: u64,
        max_dict_size: u64,
        dest_unp_size: u64,
        solid: bool,
    ) UnpackError!void {
        if (self.in_buf.len == 0) {
            self.in_buf = try self.allocator.alloc(u8, max_input_buf_size);
        }
        try self.window.configure(win_size, max_dict_size, solid);

        if (!solid) {
            self.old_dist = @splat(0);
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
            self.tables_read = false;
            self.audio_block = false;
            self.channels = 1;
            self.cur_channel = 0;
            self.channel_delta = 0;
            self.aud_v = .{ .{}, .{}, .{}, .{} };
            self.old_table20 = @splat(0);
        }

        self.total_dest = dest_unp_size;
        self.written_file_size = 0;
        self.br = BitReader.init(self.in_buf[0..0]);
        self.read_top = 0;

        try self.fillInputBuf(source);
        if (!solid or !self.tables_read) {
            if (!try self.readTables20(source)) return error.InvalidHuffmanTable;
        }
        self.dest_left = @as(i64, @intCast(dest_unp_size)) - 1;

        while (self.dest_left >= 0) {
            self.window.unp_ptr = self.window.wrapUp(self.window.unp_ptr);
            if (self.window.prev_ptr > self.window.unp_ptr) {
                self.window.first_win_done = true;
            }
            self.window.prev_ptr = self.window.unp_ptr;

            if (self.br.in_addr + 30 > self.read_top) {
                try self.fillInputBuf(source);
                if (self.br.in_addr >= self.read_top) break;
            }
            if (self.window.wr_ptr != self.window.unp_ptr and
                self.window.distanceMod(self.window.wr_ptr, self.window.unp_ptr) < 270)
            {
                try self.flushWindow20(sink);
            }

            if (self.audio_block) {
                const audio_num = self.md[self.cur_channel].decode(&self.br);
                if (audio_num == 256) {
                    if (!try self.readTables20(source)) break;
                    continue;
                }
                const ch = self.decodeAudio(@intCast(audio_num));
                self.window.putByte(ch);
                self.cur_channel += 1;
                if (self.cur_channel == self.channels) self.cur_channel = 0;
                self.dest_left -= 1;
                continue;
            }

            const number = self.ld.decode(&self.br);
            if (number < 256) {
                self.window.putByte(@truncate(number));
                self.dest_left -= 1;
                continue;
            }
            if (number > 269) {
                const slot = number - 270;
                if (slot >= l_decode.len) return error.CorruptCompressedData;
                var length: usize = @as(usize, l_decode[slot]) + 3;
                const l_bit = l_bits[slot];
                if (l_bit > 0) {
                    const rshift: u4 = @intCast(@as(u5, 16) - l_bit);
                    length += self.br.getBits16() >> rshift;
                    self.br.addBits(l_bit);
                }

                const dist_num = self.dd.decode(&self.br);
                if (dist_num >= dc20) return error.CorruptCompressedData;
                var distance: usize = d_decode[dist_num] + 1;
                const d_bit = d_bits[dist_num];
                if (d_bit > 0) {
                    if (d_bit == 16) {
                        distance += self.br.getBits16();
                    } else {
                        const rshift: u4 = @intCast(@as(u5, 16) - d_bit);
                        distance += self.br.getBits16() >> rshift;
                    }
                    self.br.addBits(d_bit);
                }

                if (distance >= 0x2000) {
                    length += 1;
                    if (distance >= 0x4_0000) length += 1;
                }
                self.copyString20(length, distance);
                continue;
            }
            if (number == 269) {
                if (!try self.readTables20(source)) break;
                continue;
            }
            if (number == 256) {
                self.copyString20(self.last_length, self.last_dist);
                continue;
            }
            if (number < 261) {
                const dist_idx = (self.old_dist_ptr -% (number - 256)) & 3;
                const distance = self.old_dist[dist_idx];
                const len_num = self.rd.decode(&self.br);
                if (len_num >= l_decode.len) return error.CorruptCompressedData;
                var length: usize = @as(usize, l_decode[len_num]) + 2;
                const l_bit = l_bits[len_num];
                if (l_bit > 0) {
                    const rshift: u4 = @intCast(@as(u5, 16) - l_bit);
                    length += self.br.getBits16() >> rshift;
                    self.br.addBits(l_bit);
                }
                if (distance >= 0x101) {
                    length += 1;
                    if (distance >= 0x2000) {
                        length += 1;
                        if (distance >= 0x4_0000) length += 1;
                    }
                }
                self.copyString20(length, distance);
                continue;
            }
            // number in 261..268: short distance len=2
            const sd_slot = number - 261;
            var distance: usize = @as(usize, sd_decode[sd_slot]) + 1;
            const sd_bit = sd_bits[sd_slot];
            if (sd_bit > 0) {
                const rshift: u4 = @intCast(@as(u5, 16) - sd_bit);
                distance += self.br.getBits16() >> rshift;
                self.br.addBits(sd_bit);
            }
            self.copyString20(2, distance);
        }

        // ReadLastTables (`unpack20.cpp:265-276`)
        if (self.read_top >= self.br.in_addr + 5) {
            if (self.audio_block) {
                if (self.md[self.cur_channel].decode(&self.br) == 256) {
                    _ = try self.readTables20(source);
                }
            } else {
                if (self.ld.decode(&self.br) == 269) {
                    _ = try self.readTables20(source);
                }
            }
        }
        try self.flushWindow20(sink);
    }

    fn copyString20(self: *Unpack20, length: usize, distance: usize) void {
        self.last_dist = distance;
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_length = length;
        self.dest_left -= @intCast(length);
        self.window.copyString(length, distance);
    }

    fn fillInputBuf(self: *Unpack20, source: PackedSource) UnpackError!void {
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
    }

    fn flushWindow20(self: *Unpack20, sink: OutputSink) UnpackError!void {
        const start = self.window.wr_ptr;
        const end = self.window.unp_ptr;
        if (end == start) return;
        if (end < start) {
            try self.writeCapped(self.window.buf[start..self.window.max_win_size], sink);
            try self.writeCapped(self.window.buf[0..end], sink);
        } else {
            try self.writeCapped(self.window.buf[start..end], sink);
        }
        self.window.wr_ptr = end;
    }

    fn writeCapped(self: *Unpack20, data: []const u8, sink: OutputSink) UnpackError!void {
        if (data.len == 0 or self.written_file_size >= self.total_dest) return;
        const left = self.total_dest - self.written_file_size;
        const to_write: usize = @intCast(@min(@as(u64, data.len), left));
        if (to_write > 0) try sink.write(data[0..to_write]);
        self.written_file_size += data.len;
    }

    fn readTables20(self: *Unpack20, source: PackedSource) UnpackError!bool {
        if (self.br.in_addr + 25 > self.read_top) {
            try self.fillInputBuf(source);
        }
        const bit_field = self.br.getBits16();
        self.audio_block = (bit_field & 0x8000) != 0;
        if ((bit_field & 0x4000) == 0) {
            self.old_table20 = @splat(0);
        }
        self.br.addBits(2);

        var table_size: usize = undefined;
        if (self.audio_block) {
            self.channels = ((bit_field >> 12) & 3) + 1;
            if (self.cur_channel >= self.channels) self.cur_channel = 0;
            self.br.addBits(2);
            table_size = mc20 * self.channels;
        } else {
            table_size = nc20 + dc20 + rc20;
        }

        var bit_length: [bc20]u8 = @splat(0);
        for (&bit_length) |*bl| {
            bl.* = @truncate(self.br.getBits16() >> 12);
            self.br.addBits(4);
        }
        self.bd.build(&bit_length);

        var table: [mc20 * 4]u8 = @splat(0);
        var i: usize = 0;
        while (i < table_size) {
            if (self.br.in_addr + 5 > self.read_top) {
                try self.fillInputBuf(source);
            }
            const num = self.bd.decode(&self.br);
            if (num < 16) {
                table[i] = @truncate((num + self.old_table20[i]) & 0x0f);
                i += 1;
            } else if (num == 16) {
                if (i == 0) return false;
                var n: usize = (self.br.getBits16() >> 14) + 3;
                self.br.addBits(2);
                const prev = table[i - 1];
                while (n > 0 and i < table_size) : (n -= 1) {
                    table[i] = prev;
                    i += 1;
                }
            } else {
                var n: usize = undefined;
                if (num == 17) {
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
        if (self.br.in_addr > self.read_top) return true;

        if (self.audio_block) {
            var ch: usize = 0;
            while (ch < self.channels) : (ch += 1) {
                self.md[ch].build(table[ch * mc20 .. (ch + 1) * mc20]);
            }
        } else {
            self.ld.build(table[0..nc20]);
            self.dd.build(table[nc20 .. nc20 + dc20]);
            self.rd.build(table[nc20 + dc20 .. nc20 + dc20 + rc20]);
        }
        @memcpy(self.old_table20[0..table_size], table[0..table_size]);
        return true;
    }

    fn decodeAudio(self: *Unpack20, delta_raw: u8) u8 {
        const v = &self.aud_v[self.cur_channel];
        v.byte_count +%= 1;
        v.d4 = v.d3;
        v.d3 = v.d2;
        v.d2 = v.last_delta - v.d1;
        v.d1 = v.last_delta;

        const pch_raw: i32 = (8 * v.last_char) +%
            (v.k1 *% v.d1) +% (v.k2 *% v.d2) +% (v.k3 *% v.d3) +%
            (v.k4 *% v.d4) +% (v.k5 *% self.channel_delta);
        const pch: u8 = @truncate((@as(u32, @bitCast(pch_raw)) >> 3) & 0xff);
        const ch: u8 = pch -% delta_raw;

        const signed_d: i32 = @as(i8, @bitCast(delta_raw));
        const d: i32 = @bitCast(@as(u32, @bitCast(signed_d)) << 3);

        v.dif[0] +%= @abs(d);
        v.dif[1] +%= @abs(d -% v.d1);
        v.dif[2] +%= @abs(d +% v.d1);
        v.dif[3] +%= @abs(d -% v.d2);
        v.dif[4] +%= @abs(d +% v.d2);
        v.dif[5] +%= @abs(d -% v.d3);
        v.dif[6] +%= @abs(d +% v.d3);
        v.dif[7] +%= @abs(d -% v.d4);
        v.dif[8] +%= @abs(d +% v.d4);
        v.dif[9] +%= @abs(d -% self.channel_delta);
        v.dif[10] +%= @abs(d +% self.channel_delta);

        const diff_u8: u8 = ch -% @as(u8, @truncate(@as(u32, @bitCast(v.last_char))));
        v.last_delta = @as(i8, @bitCast(diff_u8));
        self.channel_delta = v.last_delta;
        v.last_char = ch;

        if ((v.byte_count & 0x1f) == 0) {
            var min_dif = v.dif[0];
            var num_min: usize = 0;
            v.dif[0] = 0;
            var idx: usize = 1;
            while (idx < v.dif.len) : (idx += 1) {
                if (v.dif[idx] < min_dif) {
                    min_dif = v.dif[idx];
                    num_min = idx;
                }
                v.dif[idx] = 0;
            }
            switch (num_min) {
                1 => if (v.k1 >= -16) {
                    v.k1 -= 1;
                },
                2 => if (v.k1 < 16) {
                    v.k1 += 1;
                },
                3 => if (v.k2 >= -16) {
                    v.k2 -= 1;
                },
                4 => if (v.k2 < 16) {
                    v.k2 += 1;
                },
                5 => if (v.k3 >= -16) {
                    v.k3 -= 1;
                },
                6 => if (v.k3 < 16) {
                    v.k3 += 1;
                },
                7 => if (v.k4 >= -16) {
                    v.k4 -= 1;
                },
                8 => if (v.k4 < 16) {
                    v.k4 += 1;
                },
                9 => if (v.k5 >= -16) {
                    v.k5 -= 1;
                },
                10 => if (v.k5 < 16) {
                    v.k5 += 1;
                },
                else => {},
            }
        }
        return ch;
    }
};

test "Unpack20 audio predictor adapts without overflow" {
    var unp = Unpack20.init(testing.allocator);
    defer unp.deinit();

    // Feed 35 zero deltas -> output stays 0 and triggers K-adaptation at byte_count == 32
    var i: usize = 0;
    while (i < 35) : (i += 1) {
        try testing.expectEqual(@as(u8, 0), unp.decodeAudio(0));
    }
}
