//! Safe filesystem extraction (`extractToDir`), path-traversal & symlink containment
//! guards, timestamps/permissions, symlinks, hardlinks, and RAR5 copy-references.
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
const Io = std.Io;
const Allocator = std.mem.Allocator;
const rar5 = @import("rar5_headers.zig");

pub const OverwriteMode = enum {
    fail,
    skip,
    overwrite,
};

pub const ExtractDirOptions = struct {
    overwrite: OverwriteMode = .fail,
    flatten_paths: bool = false,
    keep_broken: bool = false,
    allow_symlinks: bool = true,
    allow_hardlinks: bool = true,
    /// When non-empty, only entries matching one of these normalized paths are extracted.
    filter_paths: []const []const u8 = &.{},
};

pub const ExtractStats = struct {
    files_extracted: usize = 0,
    dirs_created: usize = 0,
    links_created: usize = 0,
    entries_skipped: usize = 0,
};

pub const ExtractPathError = error{
    UnsafePathTraversal,
    UnsafeLinkTarget,
    EmptyPath,
} || Allocator.Error;

/// Sanitizes an archive entry path to a safe relative POSIX-slash path strictly inside
/// the destination directory. Rejects NUL bytes, Windows drive prefixes (`C:`), UNC paths,
/// and any `..` traversal component.
pub fn sanitizeRelativePath(
    allocator: Allocator,
    raw_path: []const u8,
    flatten: bool,
) ExtractPathError![]u8 {
    if (raw_path.len == 0) return error.EmptyPath;

    // Reject NUL bytes and Windows drive prefixes (e.g. "C:\..." or "C:foo")
    if (std.mem.findScalar(u8, raw_path, 0) != null) return error.UnsafePathTraversal;
    if (raw_path.len >= 2 and std.ascii.isAlphabetic(raw_path[0]) and raw_path[1] == ':') {
        return error.UnsafePathTraversal;
    }

    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);

    var start: usize = 0;
    while (start < raw_path.len) {
        var end = start;
        while (end < raw_path.len and raw_path[end] != '/' and raw_path[end] != '\\') : (end += 1) {}
        const comp = raw_path[start..end];
        start = end + 1;

        if (comp.len == 0 or std.mem.eql(u8, comp, ".")) continue;
        if (std.mem.eql(u8, comp, "..")) return error.UnsafePathTraversal;
        if (std.mem.findScalar(u8, comp, ':') != null and builtin.os.tag == .windows) {
            return error.UnsafePathTraversal;
        }
        try parts.append(allocator, comp);
    }

    if (parts.items.len == 0) return error.EmptyPath;

    if (flatten) {
        return allocator.dupe(u8, parts.items[parts.items.len - 1]);
    }

    return std.mem.join(allocator, "/", parts.items);
}

/// Validates that a symlink target resolved relative to `link_rel_path`'s parent directory
/// stays strictly inside the destination directory root (never escapes above depth 0).
pub fn validateContainedSymlinkTarget(
    allocator: Allocator,
    link_rel_path: []const u8,
    raw_target: []const u8,
) ExtractPathError![]u8 {
    if (raw_target.len == 0) return error.UnsafeLinkTarget;
    if (std.mem.findScalar(u8, raw_target, 0) != null) return error.UnsafeLinkTarget;
    if (raw_target[0] == '/' or raw_target[0] == '\\') return error.UnsafeLinkTarget;
    if (raw_target.len >= 2 and std.ascii.isAlphabetic(raw_target[0]) and raw_target[1] == ':') {
        return error.UnsafeLinkTarget;
    }

    // Starting depth = number of parent directory components of `link_rel_path`
    var depth: isize = 0;
    if (std.mem.findScalarLast(u8, link_rel_path, '/')) |slash| {
        var it = std.mem.splitScalar(u8, link_rel_path[0..slash], '/');
        while (it.next()) |seg| {
            if (seg.len > 0 and !std.mem.eql(u8, seg, ".")) depth += 1;
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var start: usize = 0;
    var first = true;
    while (start < raw_target.len) {
        var end = start;
        while (end < raw_target.len and raw_target[end] != '/' and raw_target[end] != '\\') : (end += 1) {}
        const comp = raw_target[start..end];
        start = end + 1;

        if (comp.len == 0 or std.mem.eql(u8, comp, ".")) continue;
        if (std.mem.eql(u8, comp, "..")) {
            depth -= 1;
            if (depth < 0) return error.UnsafeLinkTarget;
        } else {
            depth += 1;
        }

        if (!first) try out.append(allocator, '/');
        try out.appendSlice(allocator, comp);
        first = false;
    }

    if (out.items.len == 0) return error.UnsafeLinkTarget;
    return out.toOwnedSlice(allocator);
}

pub fn entryMatchesFilters(entry_name: []const u8, filters: []const []const u8) bool {
    if (filters.len == 0) return true;
    for (filters) |f| {
        if (std.mem.eql(u8, entry_name, f)) return true;
        // Also allow matching directory prefix ("docs" matches "docs/hello.txt")
        if (entry_name.len > f.len and
            std.mem.startsWith(u8, entry_name, f) and
            (entry_name[f.len] == '/' or entry_name[f.len] == '\\'))
        {
            return true;
        }
    }
    return false;
}

/// Extracts all matching entries from `archive` safely into `dest_dir`.
pub fn extractArchiveToDir(
    archive: anytype,
    io: Io,
    dest_dir: Io.Dir,
    opts: ExtractDirOptions,
) !ExtractStats {
    const allocator = archive.allocator;
    var stats = ExtractStats{};

    while (try archive.next()) |entry| {
        if (!entryMatchesFilters(entry.name, opts.filter_paths)) {
            try archive.skipCurrent();
            stats.entries_skipped += 1;
            continue;
        }

        const safe_path = try sanitizeRelativePath(allocator, entry.name, opts.flatten_paths);
        defer allocator.free(safe_path);

        if (entry.is_dir) {
            if (!opts.flatten_paths) {
                try dest_dir.createDirPath(io, safe_path);
                stats.dirs_created += 1;
            }
            try archive.skipCurrent();
            continue;
        }

        // Ensure parent directory exists
        if (std.mem.findScalarLast(u8, safe_path, '/')) |slash| {
            try dest_dir.createDirPath(io, safe_path[0..slash]);
        }

        switch (entry.redir_type) {
            .unix_symlink, .win_symlink => {
                try archive.skipCurrent();
                if (!opts.allow_symlinks) {
                    stats.entries_skipped += 1;
                    continue;
                }
                const raw_target = entry.redir_target orelse continue;
                const safe_target = try validateContainedSymlinkTarget(allocator, safe_path, raw_target);
                defer allocator.free(safe_target);

                if (opts.overwrite == .overwrite) {
                    dest_dir.deleteFile(io, safe_path) catch {};
                }
                dest_dir.symLink(io, safe_target, safe_path, .{
                    .is_directory = entry.redir_dir_target,
                }) catch |err| switch (err) {
                    error.PathAlreadyExists => if (opts.overwrite == .skip) {
                        stats.entries_skipped += 1;
                        continue;
                    } else return err,
                    else => return err,
                };
                stats.links_created += 1;
            },
            .hardlink => {
                try archive.skipCurrent();
                if (!opts.allow_hardlinks) {
                    stats.entries_skipped += 1;
                    continue;
                }
                const raw_target = entry.redir_target orelse continue;
                const safe_target = try sanitizeRelativePath(allocator, raw_target, opts.flatten_paths);
                defer allocator.free(safe_target);

                if (opts.overwrite == .overwrite) {
                    dest_dir.deleteFile(io, safe_path) catch {};
                }
                dest_dir.hardLink(safe_target, dest_dir, safe_path, io, .{}) catch |err| switch (err) {
                    error.PathAlreadyExists => if (opts.overwrite == .skip) {
                        stats.entries_skipped += 1;
                        continue;
                    } else return err,
                    else => return err,
                };
                stats.links_created += 1;
            },
            .file_copy => {
                try archive.skipCurrent();
                const raw_src = entry.redir_target orelse continue;
                const safe_src = try sanitizeRelativePath(allocator, raw_src, opts.flatten_paths);
                defer allocator.free(safe_src);

                const src_file = try dest_dir.openFile(io, safe_src, .{});
                defer src_file.close(io);

                const dst_file = dest_dir.createFile(io, safe_path, .{
                    .exclusive = (opts.overwrite != .overwrite),
                    .truncate = (opts.overwrite == .overwrite),
                }) catch |err| switch (err) {
                    error.PathAlreadyExists => if (opts.overwrite == .skip) {
                        stats.entries_skipped += 1;
                        continue;
                    } else return err,
                    else => return err,
                };
                defer dst_file.close(io);

                var rbuf: [8192]u8 = undefined;
                var wbuf: [8192]u8 = undefined;
                var fr = src_file.reader(io, &rbuf);
                var fw = dst_file.writer(io, &wbuf);
                _ = try fr.interface.streamRemaining(&fw.interface);
                try fw.interface.flush();
                applyFileMetadata(dst_file, io, entry);
                stats.files_extracted += 1;
            },
            .none, .junction, .unknown => {
                const file = dest_dir.createFile(io, safe_path, .{
                    .exclusive = (opts.overwrite != .overwrite),
                    .truncate = (opts.overwrite == .overwrite),
                }) catch |err| switch (err) {
                    error.PathAlreadyExists => if (opts.overwrite == .skip) {
                        try archive.skipCurrent();
                        stats.entries_skipped += 1;
                        continue;
                    } else return err,
                    else => return err,
                };

                var write_buf: [16 * 1024]u8 = undefined;
                var fw = file.writer(io, &write_buf);

                const extract_res = archive.extractCurrent(&fw.interface);
                if (extract_res) |_| {
                    try fw.interface.flush();
                    applyFileMetadata(file, io, entry);
                    file.close(io);
                    stats.files_extracted += 1;
                } else |err| {
                    fw.interface.flush() catch {};
                    file.close(io);
                    if (!opts.keep_broken) {
                        dest_dir.deleteFile(io, safe_path) catch {};
                    }
                    return err;
                }
            },
        }
    }

    return stats;
}

fn applyFileMetadata(file: Io.File, io: Io, entry: anytype) void {
    if (entry.mtime_ns != null or entry.atime_ns != null) {
        const mtime: Io.File.SetTimestamp = if (entry.mtime_ns) |ns|
            .{ .new = Io.Timestamp.fromNanoseconds(ns) }
        else
            .unchanged;
        const atime: Io.File.SetTimestamp = if (entry.atime_ns) |ns|
            .{ .new = Io.Timestamp.fromNanoseconds(ns) }
        else
            .unchanged;
        file.setTimestamps(io, .{
            .access_timestamp = atime,
            .modify_timestamp = mtime,
        }) catch {};
    }

    if (builtin.os.tag != .windows and entry.host_os == rar5.HostOs.unix) {
        const mode: u32 = @truncate(entry.file_attr & 0o777);
        if (mode != 0) {
            file.setPermissions(io, Io.File.Permissions.fromMode(@intCast(mode))) catch {};
        }
    }
}

test "sanitizeRelativePath blocks traversal, absolute/drive paths, and normalizes slashes" {
    const ok1 = try sanitizeRelativePath(testing.allocator, "docs\\sub/./hello.txt", false);
    defer testing.allocator.free(ok1);
    try testing.expectEqualStrings("docs/sub/hello.txt", ok1);

    const flat = try sanitizeRelativePath(testing.allocator, "docs/sub/hello.txt", true);
    defer testing.allocator.free(flat);
    try testing.expectEqualStrings("hello.txt", flat);

    try testing.expectError(error.UnsafePathTraversal, sanitizeRelativePath(testing.allocator, "../evil.txt", false));
    try testing.expectError(error.UnsafePathTraversal, sanitizeRelativePath(testing.allocator, "a/b/../../../evil.txt", false));
    try testing.expectError(error.UnsafePathTraversal, sanitizeRelativePath(testing.allocator, "C:\\Windows\\system.ini", false));
    try testing.expectError(error.UnsafePathTraversal, sanitizeRelativePath(testing.allocator, "bad\x00name.txt", false));
}

test "validateContainedSymlinkTarget confines links inside destination dir" {
    const ok_sib = try validateContainedSymlinkTarget(testing.allocator, "docs/link.txt", "hello.txt");
    defer testing.allocator.free(ok_sib);
    try testing.expectEqualStrings("hello.txt", ok_sib);

    const ok_up = try validateContainedSymlinkTarget(testing.allocator, "a/b/link.txt", "../shared/file.txt");
    defer testing.allocator.free(ok_up);
    try testing.expectEqualStrings("../shared/file.txt", ok_up);

    // Escapes root: "a/link.txt" has parent depth 1; "../../etc/passwd" drops to -1!
    try testing.expectError(error.UnsafeLinkTarget, validateContainedSymlinkTarget(testing.allocator, "a/link.txt", "../../etc/passwd"));
    try testing.expectError(error.UnsafeLinkTarget, validateContainedSymlinkTarget(testing.allocator, "link.txt", "../outside.txt"));
    try testing.expectError(error.UnsafeLinkTarget, validateContainedSymlinkTarget(testing.allocator, "link.txt", "/etc/passwd"));
    try testing.expectError(error.UnsafeLinkTarget, validateContainedSymlinkTarget(testing.allocator, "link.txt", "C:\\evil.txt"));
}
