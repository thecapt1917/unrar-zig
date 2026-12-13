//! Coverage-guided Zig 0.17.1 fuzz tests (`std.testing.fuzz` + `std.testing.Smith`)
//! verifying that untrusted/malformed RAR 5.0 and RAR 3.x inputs never panic, leak,
//! or escape destination path boundaries.
//!
//! Run continuously with: `zig build test --fuzz` (or `.\build.ps1 -Action fuzz`).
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
const Io = std.Io;
const rar5 = @import("rar5_headers.zig");
const rar3 = @import("rar3_headers.zig");
const archive = @import("archive.zig");
const unpack50 = @import("unpack50.zig");
const unpack30 = @import("unpack30.zig");
const extract = @import("extract.zig");

const SliceSrc = struct {
    data: []const u8,
    pos: usize = 0,

    fn readFn(ctx: *anyopaque, dst: []u8) anyerror!usize {
        const self: *SliceSrc = @ptrCast(@alignCast(ctx));
        const n = @min(self.data.len - self.pos, dst.len);
        @memcpy(dst[0..n], self.data[self.pos .. self.pos + n]);
        self.pos += n;
        return n;
    }

    fn source(self: *SliceSrc) unpack50.PackedSource {
        return .{ .ctx = self, .readFn = readFn };
    }
};

const CappedNullSink = struct {
    written: usize = 0,
    limit: usize = 64 * 1024,

    fn writeFn(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *CappedNullSink = @ptrCast(@alignCast(ctx));
        self.written += data.len;
        if (self.written > self.limit) return error.OutputWriteFailed;
    }

    fn sink(self: *CappedNullSink) unpack50.OutputSink {
        return .{ .ctx = self, .writeFn = writeFn };
    }
};

fn fuzzRar5Headers(_: void, smith: *testing.Smith) !void {
    var buf: [2048]u8 = undefined;
    const len = smith.slice(&buf);
    _ = rar5.parseBlock50(buf[0..len]) catch {};
}

fn fuzzRar3HeadersAndEncName(_: void, smith: *testing.Smith) !void {
    var buf: [2048]u8 = undefined;
    const len = smith.slice(&buf);
    const data = buf[0..len];

    if (rar3.parseBlock30(testing.allocator, data)) |parsed| {
        switch (parsed.payload) {
            .file => |fh| testing.allocator.free(fh.name),
            .service => |sh| testing.allocator.free(sh.name),
            else => {},
        }
    } else |_| {}

    const split = len / 2;
    const decoded = try rar3.decodeEncName(testing.allocator, data[0..split], data[split..]);
    testing.allocator.free(decoded);
}

fn fuzzArchiveEndToEnd(_: void, smith: *testing.Smith) !void {
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);

    var r = Io.Reader.fixed(buf[0..len]);
    var arc = archive.Archive.openReader(testing.allocator, &r, .{
        .password = "secret",
        .max_dict_size = 512 * 1024,
        .max_sfx_scan = 256,
    }) catch return;
    defer arc.deinit();

    var discard_buf: [1024]u8 = undefined;
    var dw = Io.Writer.Discarding.init(&discard_buf);
    var entries: usize = 0;
    while (entries < 16) : (entries += 1) {
        const opt_entry = arc.next() catch break;
        const entry = opt_entry orelse break;
        if (entry.unp_size > 64 * 1024) {
            arc.skipCurrent() catch break;
        } else {
            arc.extractCurrent(&dw.writer) catch break;
        }
    }
}

fn fuzzUnpack50(_: void, smith: *testing.Smith) !void {
    var buf: [2048]u8 = undefined;
    const len = smith.slice(&buf);

    var unp = unpack50.Unpack50.init(testing.allocator);
    defer unp.deinit();

    var src = SliceSrc{ .data = buf[0..len] };
    var sink = CappedNullSink{};
    unp.decompress(src.source(), sink.sink(), 256 * 1024, 512 * 1024, 4096, false, 50, false) catch {};
}

fn fuzzUnpack30(_: void, smith: *testing.Smith) !void {
    var buf: [2048]u8 = undefined;
    const len = smith.slice(&buf);

    var unp = unpack30.Unpack30.init(testing.allocator);
    defer unp.deinit();
    unp.ppm.max_mem_mb = 1; // Keep fuzzing memory footprint bounded to 1 MiB

    var src = SliceSrc{ .data = buf[0..len] };
    var sink = CappedNullSink{};
    unp.decompress(src.source(), sink.sink(), 256 * 1024, 512 * 1024, 4096, false, false) catch {};
}

fn fuzzPathSanitization(_: void, smith: *testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const raw = buf[0..len];

    if (extract.sanitizeRelativePath(testing.allocator, raw, false)) |safe| {
        defer testing.allocator.free(safe);
        try testing.expect(safe.len > 0);
        try testing.expect(safe[0] != '/');
        try testing.expect(std.mem.findScalar(u8, safe, 0) == null);
        var it = std.mem.splitScalar(u8, safe, '/');
        while (it.next()) |comp| {
            try testing.expect(!std.mem.eql(u8, comp, ".."));
            try testing.expect(!std.mem.eql(u8, comp, "."));
        }
    } else |_| {}

    if (extract.validateContainedSymlinkTarget(testing.allocator, "a/b/link.txt", raw)) |target| {
        defer testing.allocator.free(target);
        try testing.expect(target.len > 0);
        try testing.expect(target[0] != '/');
        try testing.expect(std.mem.findScalar(u8, target, 0) == null);
    } else |_| {}
}

test "fuzz: RAR5 header parser" {
    try testing.fuzz({}, fuzzRar5Headers, .{});
}

test "fuzz: RAR3 header parser & encname decoder" {
    try testing.fuzz({}, fuzzRar3HeadersAndEncName, .{});
}

test "fuzz: Archive end-to-end RAR5/RAR3" {
    try testing.fuzz({}, fuzzArchiveEndToEnd, .{});
}

test "fuzz: Unpack50 LZ & filters" {
    try testing.fuzz({}, fuzzUnpack50, .{});
}

test "fuzz: Unpack30 LZ29, PPMd & RARVM" {
    try testing.fuzz({}, fuzzUnpack30, .{});
}

test "fuzz: path traversal & symlink containment invariants" {
    try testing.fuzz({}, fuzzPathSanitization, .{});
}
