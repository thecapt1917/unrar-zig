//! RAR 5.0 8-way parallel tree BLAKE2sp-256 checksum (`blake2s.cpp` + `blake2sp.cpp`).
//!
//! Note: `std.crypto.hash.blake2.Blake2s256` hardcodes sequential parameters
//! (`fanout = 1, depth = 1`) and omits `last_node` (`f[1]`). RAR 5.0 file hashes
//! use BLAKE2sp (`fanout = 8, depth = 2, inner_length = 32`) with `last_node`
//! set on leaf 7 and on the root node.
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

pub const block_length: usize = 64;
pub const digest_length: usize = 32;
pub const parallelism_degree: usize = 8;
const stripe_length: usize = parallelism_degree * block_length; // 512 bytes

const iv = [8]u32{
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
};

const sigma = [10][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
};

const NodeState = struct {
    h: [8]u32,
    t0: u32 = 0,
    t1: u32 = 0,
    f0: u32 = 0,
    f1: u32 = 0,
    buf: [2 * block_length]u8 = @splat(0),
    buflen: usize = 0,
    last_node: bool = false,

    fn initParam(node_offset: u32, node_depth: u32, is_last_node: bool) NodeState {
        var s = NodeState{
            .h = iv,
            .last_node = is_last_node,
        };
        // BLAKE2sp parameter block: digest=32, key=0, fanout=8, depth=2, inner=32
        s.h[0] ^= 0x0208_0020;
        s.h[2] ^= node_offset;
        s.h[3] ^= (node_depth << 16) | 0x2000_0000;
        return s;
    }

    inline fn incrementCounter(self: *NodeState, inc: u32) void {
        const res = @addWithOverflow(self.t0, inc);
        self.t0 = res[0];
        self.t1 +%= res[1];
    }

    inline fn gRound(v: *[16]u32, m: *const [16]u32, r: usize, i: usize, a: usize, b: usize, c: usize, d: usize) void {
        v[a] = v[a] +% v[b] +% m[sigma[r][2 * i + 0]];
        v[d] = std.math.rotr(u32, v[d] ^ v[a], 16);
        v[c] = v[c] +% v[d];
        v[b] = std.math.rotr(u32, v[b] ^ v[c], 12);
        v[a] = v[a] +% v[b] +% m[sigma[r][2 * i + 1]];
        v[d] = std.math.rotr(u32, v[d] ^ v[a], 8);
        v[c] = v[c] +% v[d];
        v[b] = std.math.rotr(u32, v[b] ^ v[c], 7);
    }

    fn compress(self: *NodeState, block: *const [block_length]u8) void {
        var m: [16]u32 = undefined;
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            m[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .little);
        }

        var v: [16]u32 = undefined;
        i = 0;
        while (i < 8) : (i += 1) {
            v[i] = self.h[i];
        }
        v[8] = iv[0];
        v[9] = iv[1];
        v[10] = iv[2];
        v[11] = iv[3];
        v[12] = self.t0 ^ iv[4];
        v[13] = self.t1 ^ iv[5];
        v[14] = self.f0 ^ iv[6];
        v[15] = self.f1 ^ iv[7];

        var r: usize = 0;
        while (r < 10) : (r += 1) {
            gRound(&v, &m, r, 0, 0, 4, 8, 12);
            gRound(&v, &m, r, 1, 1, 5, 9, 13);
            gRound(&v, &m, r, 2, 2, 6, 10, 14);
            gRound(&v, &m, r, 3, 3, 7, 11, 15);
            gRound(&v, &m, r, 4, 0, 5, 10, 15);
            gRound(&v, &m, r, 5, 1, 6, 11, 12);
            gRound(&v, &m, r, 6, 2, 7, 8, 13);
            gRound(&v, &m, r, 7, 3, 4, 9, 14);
        }

        i = 0;
        while (i < 8) : (i += 1) {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(self: *NodeState, input: []const u8) void {
        var in = input;
        while (in.len > 0) {
            const left = self.buflen;
            const fill = (2 * block_length) - left;
            if (in.len > fill) {
                @memcpy(self.buf[left .. left + fill], in[0..fill]);
                self.buflen += fill;
                self.incrementCounter(@intCast(block_length));
                self.compress(self.buf[0..block_length]);
                // Shift upper 64-byte block down so final block remains buffered for last-block flag
                var tmp: [block_length]u8 = undefined;
                @memcpy(&tmp, self.buf[block_length .. 2 * block_length]);
                @memcpy(self.buf[0..block_length], &tmp);
                self.buflen -= block_length;
                in = in[fill..];
            } else {
                @memcpy(self.buf[left .. left + in.len], in);
                self.buflen += in.len;
                break;
            }
        }
    }

    fn final(self: *NodeState, out: *[digest_length]u8) void {
        if (self.buflen > block_length) {
            self.incrementCounter(@intCast(block_length));
            self.compress(self.buf[0..block_length]);
            self.buflen -= block_length;
            var tmp: [block_length]u8 = @splat(0);
            @memcpy(tmp[0..self.buflen], self.buf[block_length .. block_length + self.buflen]);
            @memcpy(self.buf[0..block_length], &tmp);
        }
        self.incrementCounter(@intCast(self.buflen));
        if (self.last_node) {
            self.f1 = 0xffff_ffff;
        }
        self.f0 = 0xffff_ffff;
        @memset(self.buf[self.buflen .. 2 * block_length], 0);
        self.compress(self.buf[0..block_length]);

        var i: usize = 0;
        while (i < 8) : (i += 1) {
            std.mem.writeInt(u32, out[i * 4 ..][0..4], self.h[i], .little);
        }
    }
};

pub const Blake2sp = struct {
    leaves: [parallelism_degree]NodeState,
    root: NodeState,
    buf: [stripe_length]u8 = @splat(0),
    buflen: usize = 0,

    pub fn init() Blake2sp {
        var leaves: [parallelism_degree]NodeState = undefined;
        var i: u32 = 0;
        while (i < parallelism_degree) : (i += 1) {
            leaves[i] = NodeState.initParam(i, 0, i == (parallelism_degree - 1));
        }
        return .{
            .leaves = leaves,
            .root = NodeState.initParam(0, 1, true),
        };
    }

    pub fn update(self: *Blake2sp, input: []const u8) void {
        var in = input;
        var left = self.buflen;
        const fill = stripe_length - left;

        if (left != 0 and in.len >= fill) {
            @memcpy(self.buf[left .. left + fill], in[0..fill]);
            var i: usize = 0;
            while (i < parallelism_degree) : (i += 1) {
                self.leaves[i].update(self.buf[i * block_length .. (i + 1) * block_length]);
            }
            in = in[fill..];
            left = 0;
        }

        while (in.len >= stripe_length) {
            var i: usize = 0;
            while (i < parallelism_degree) : (i += 1) {
                self.leaves[i].update(in[i * block_length .. (i + 1) * block_length]);
            }
            in = in[stripe_length..];
        }

        if (in.len > 0) {
            @memcpy(self.buf[left .. left + in.len], in);
        }
        self.buflen = left + in.len;
    }

    pub fn final(self: *Blake2sp, digest: *[digest_length]u8) void {
        var leaf_hashes: [parallelism_degree][digest_length]u8 = undefined;
        var i: usize = 0;
        while (i < parallelism_degree) : (i += 1) {
            const start = i * block_length;
            if (self.buflen > start) {
                const rem = @min(self.buflen - start, block_length);
                self.leaves[i].update(self.buf[start .. start + rem]);
            }
            self.leaves[i].final(&leaf_hashes[i]);
        }

        i = 0;
        while (i < parallelism_degree) : (i += 1) {
            self.root.update(&leaf_hashes[i]);
        }
        self.root.final(digest);
    }

    pub fn hash(input: []const u8, digest: *[digest_length]u8) void {
        var state = Blake2sp.init();
        state.update(input);
        state.final(digest);
    }
};

fn expectDigestHex(expected_hex: *const [64]u8, actual: *const [digest_length]u8) !void {
    var expected: [digest_length]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, expected_hex);
    try testing.expectEqualSlices(u8, &expected, actual);
}

test "Blake2sp empty, short, leaf-boundary, stripe-boundary, and multi-stripe vectors" {
    var out: [digest_length]u8 = undefined;

    Blake2sp.hash("", &out);
    try expectDigestHex("dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f", &out);

    Blake2sp.hash(&.{0x00}, &out);
    try expectDigestHex("a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239", &out);

    Blake2sp.hash("abc", &out);
    try expectDigestHex("70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5", &out);

    var seq64: [64]u8 = undefined;
    for (&seq64, 0..) |*b, idx| b.* = @truncate(idx);
    Blake2sp.hash(&seq64, &out);
    try expectDigestHex("52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5", &out);

    var seq512: [512]u8 = undefined;
    for (&seq512, 0..) |*b, idx| b.* = @truncate(idx);
    Blake2sp.hash(&seq512, &out);
    try expectDigestHex("322ce06cc141a0b3d89bcdcfcb385975dbca56e5719a78c34000fcec2e15b55d", &out);

    var seq1000: [1000]u8 = undefined;
    for (&seq1000, 0..) |*b, idx| b.* = @truncate(idx * 7);
    Blake2sp.hash(&seq1000, &out);
    try expectDigestHex("7d22a5d406083be8f5680305ffc9b40d2787a50c1c32227d93eaf397a92214a6", &out);

    // Verify chunked streaming across unaligned 13-byte updates matches one-shot
    var stream_state = Blake2sp.init();
    var pos: usize = 0;
    while (pos < seq1000.len) {
        const chunk = @min(13, seq1000.len - pos);
        stream_state.update(seq1000[pos .. pos + chunk]);
        pos += chunk;
    }
    var streamed_out: [digest_length]u8 = undefined;
    stream_state.final(&streamed_out);
    try testing.expectEqualSlices(u8, &out, &streamed_out);
}
