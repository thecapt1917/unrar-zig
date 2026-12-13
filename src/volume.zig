//! Multi-volume archive naming (`.partN.rar` and `.rar`/`.r00`) and pluggable
//! `VolumeProvider` for in-memory and filesystem split archives (`volume.cpp`, `pathfn.cpp`).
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
const Allocator = std.mem.Allocator;

pub const VolumeHandle = struct {
    reader: *Io.Reader,
    name: []const u8 = "",
    ctx: ?*anyopaque = null,
    closeFn: ?*const fn (ctx: *anyopaque) void = null,

    pub fn close(self: *VolumeHandle) void {
        if (self.closeFn) |f| {
            if (self.ctx) |c| f(c);
        }
        self.closeFn = null;
        self.ctx = null;
    }
};

pub const VolumeProvider = struct {
    ctx: *anyopaque,
    /// Opens the next volume following `prev_name` (`next_index` starts at 1 for volume #2).
    /// Returns `null` when no next volume is available.
    openNextFn: *const fn (
        ctx: *anyopaque,
        allocator: Allocator,
        prev_name: []const u8,
        next_index: usize,
        old_numbering: bool,
    ) anyerror!?VolumeHandle,

    pub fn openNext(
        self: VolumeProvider,
        allocator: Allocator,
        prev_name: []const u8,
        next_index: usize,
        old_numbering: bool,
    ) anyerror!?VolumeHandle {
        return self.openNextFn(self.ctx, allocator, prev_name, next_index, old_numbering);
    }
};

fn findExtDot(name: []const u8) ?usize {
    var i: usize = name.len;
    while (i > 0) {
        i -= 1;
        const c = name[i];
        if (c == '.') return i;
        if (c == '/' or c == '\\') return null;
    }
    return null;
}

fn isAsciiDigit(c: u8) bool {
    return c >= '0' and c <= '9';
}

/// Computes the next volume filename following UnRAR's `NextVolumeName` (`pathfn.cpp:447-503`).
/// Supports both new-style (`foo.part01.rar` -> `foo.part02.rar`, `foo.part9.rar` -> `foo.part10.rar`)
/// and old-style (`foo.rar` -> `foo.r00` -> `foo.r01` -> `foo.r99` -> `foo.s00`).
pub fn nextVolumeName(allocator: Allocator, current_name: []const u8, old_numbering: bool) Allocator.Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, current_name);

    var dot_pos = findExtDot(list.items);
    if (dot_pos == null) {
        dot_pos = list.items.len;
        try list.appendSlice(allocator, ".rar");
    } else {
        const ext = list.items[dot_pos.? + 1 ..];
        if (ext.len == 0 or
            std.ascii.eqlIgnoreCase(ext, "exe") or
            std.ascii.eqlIgnoreCase(ext, "sfx"))
        {
            list.shrinkRetainingCapacity(dot_pos.? + 1);
            try list.appendSlice(allocator, "rar");
        }
    }

    const dpos = dot_pos.?;
    if (!old_numbering) {
        // Locate last digit before extension (GetVolNumPos)
        var num_pos: usize = dpos;
        var found_digit = false;
        var scan: usize = dpos;
        while (scan > 0) {
            scan -= 1;
            const c = list.items[scan];
            if (c == '/' or c == '\\') break;
            if (isAsciiDigit(c)) {
                num_pos = scan;
                found_digit = true;
                break;
            }
        }
        if (!found_digit) {
            // Fallback: modify char right before dot if non-numeric
            if (dpos == 0) return list.toOwnedSlice(allocator);
            num_pos = dpos - 1;
        }

        while (true) {
            if (list.items[num_pos] == '9') {
                list.items[num_pos] = '0';
                if (num_pos == 0) {
                    try list.insert(allocator, 0, '1');
                    break;
                }
                num_pos -= 1;
                if (!isAsciiDigit(list.items[num_pos])) {
                    try list.insert(allocator, num_pos + 1, '1');
                    break;
                }
            } else {
                list.items[num_pos] +%= 1;
                break;
            }
        }
    } else {
        // Old style: .rar -> .r00 -> .r01 ... -> .r99 -> .s00
        if (list.items.len - dpos < 4) {
            list.shrinkRetainingCapacity(dpos + 1);
            try list.appendSlice(allocator, "rar");
        }
        if (!isAsciiDigit(list.items[dpos + 2]) or !isAsciiDigit(list.items[dpos + 3])) {
            list.shrinkRetainingCapacity(dpos + 2);
            try list.appendSlice(allocator, "00");
        } else {
            var pos: usize = list.items.len - 1;
            while (true) {
                if (list.items[pos] == '9') {
                    if (pos == 0 or list.items[pos - 1] == '.') {
                        list.items[pos] = 'a';
                        break;
                    }
                    list.items[pos] = '0';
                    pos -= 1;
                } else {
                    list.items[pos] +%= 1;
                    break;
                }
            }
        }
    }

    return list.toOwnedSlice(allocator);
}

/// In-memory multi-volume provider backed by a slice of volume buffers (volumes[0], volumes[1], ...).
pub const MemoryVolumeProvider = struct {
    volumes: []const []const u8,

    const OpenSlot = struct {
        allocator: Allocator,
        reader: Io.Reader,

        fn close(ctx: *anyopaque) void {
            const self: *OpenSlot = @ptrCast(@alignCast(ctx));
            self.allocator.destroy(self);
        }
    };

    pub fn provider(self: *const MemoryVolumeProvider) VolumeProvider {
        return .{
            .ctx = @constCast(self),
            .openNextFn = openNextFn,
        };
    }

    fn openNextFn(
        ctx: *anyopaque,
        allocator: Allocator,
        _: []const u8,
        next_index: usize,
        _: bool,
    ) anyerror!?VolumeHandle {
        const self: *const MemoryVolumeProvider = @ptrCast(@alignCast(ctx));
        if (next_index >= self.volumes.len) return null;

        const slot = try allocator.create(OpenSlot);
        slot.* = .{
            .allocator = allocator,
            .reader = Io.Reader.fixed(self.volumes[next_index]),
        };
        return VolumeHandle{
            .reader = &slot.reader,
            .ctx = slot,
            .closeFn = OpenSlot.close,
        };
    }
};

/// Filesystem multi-volume provider opening sequential `.partN.rar` / `.r00` files via `std.Io.Dir.cwd()`.
pub const FsVolumeProvider = struct {
    io: Io,

    const OpenFileSlot = struct {
        allocator: Allocator,
        io: Io,
        file: Io.File,
        name: []u8,
        buf: [16 * 1024]u8 = undefined,
        file_reader: Io.File.Reader = undefined,

        fn close(ctx: *anyopaque) void {
            const self: *OpenFileSlot = @ptrCast(@alignCast(ctx));
            self.file.close(self.io);
            self.allocator.free(self.name);
            self.allocator.destroy(self);
        }
    };

    pub fn provider(self: *const FsVolumeProvider) VolumeProvider {
        return .{
            .ctx = @constCast(self),
            .openNextFn = openNextFn,
        };
    }

    fn openNextFn(
        ctx: *anyopaque,
        allocator: Allocator,
        prev_name: []const u8,
        _: usize,
        old_numbering: bool,
    ) anyerror!?VolumeHandle {
        const self: *const FsVolumeProvider = @ptrCast(@alignCast(ctx));
        var candidate = try nextVolumeName(allocator, prev_name, old_numbering);
        var file = Io.Dir.cwd().openFile(self.io, candidate, .{}) catch |err| blk: {
            if (err == error.FileNotFound and !old_numbering) {
                allocator.free(candidate);
                candidate = try nextVolumeName(allocator, prev_name, true);
                break :blk Io.Dir.cwd().openFile(self.io, candidate, .{}) catch |err2| {
                    allocator.free(candidate);
                    if (err2 == error.FileNotFound) return null;
                    return err2;
                };
            }
            allocator.free(candidate);
            if (err == error.FileNotFound) return null;
            return err;
        };
        errdefer {
            file.close(self.io);
            allocator.free(candidate);
        }

        const slot = try allocator.create(OpenFileSlot);
        slot.* = .{
            .allocator = allocator,
            .io = self.io,
            .file = file,
            .name = candidate,
        };
        slot.file_reader = slot.file.reader(self.io, &slot.buf);
        return VolumeHandle{
            .reader = &slot.file_reader.interface,
            .name = slot.name,
            .ctx = slot,
            .closeFn = OpenFileSlot.close,
        };
    }
};

test "nextVolumeName new-style (.partN.rar) and old-style (.rar/.r00/.r99/.s00)" {
    const cases = [_]struct { in: []const u8, old: bool, out: []const u8 }{
        .{ .in = "archive.part1.rar", .old = false, .out = "archive.part2.rar" },
        .{ .in = "archive.part9.rar", .old = false, .out = "archive.part10.rar" },
        .{ .in = "archive.part09.rar", .old = false, .out = "archive.part10.rar" },
        .{ .in = "dir/archive.part099.exe", .old = false, .out = "dir/archive.part100.rar" },
        .{ .in = "legacy.rar", .old = true, .out = "legacy.r00" },
        .{ .in = "legacy.r00", .old = true, .out = "legacy.r01" },
        .{ .in = "legacy.r09", .old = true, .out = "legacy.r10" },
        .{ .in = "legacy.r99", .old = true, .out = "legacy.s00" },
    };
    for (cases) |c| {
        const got = try nextVolumeName(testing.allocator, c.in, c.old);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(c.out, got);
    }
}
