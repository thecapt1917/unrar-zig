//! Modern subcommand CLI frontend for pure Zig `unrar` (`list`, `extract`, `test`, `cat`, `comment`).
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
const Io = std.Io;
const unrar = @import("unrar");

const usage_text =
    \\unrar (pure Zig port) - RAR archive utility
    \\
    \\Usage:
    \\  unrar list    [--password <pw>] [--long] <archive.rar>
    \\  unrar test    [--password <pw>] [--threads <N>] [--max-dict <bytes>] <archive.rar> [paths...]
    \\  unrar extract [--password <pw>] [-o|--output <dir>] [--overwrite|--skip]
    \\                [--flat] [--keep-broken] [--no-symlinks] [--threads <N>]
    \\                [--max-dict <bytes>] <archive.rar> [paths...]
    \\  unrar cat     [--password <pw>] [--threads <N>] <archive.rar> <entry-path>
    \\  unrar comment [--password <pw>] <archive.rar>
    \\
;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_buf: [4096]u8 = undefined;
    var stdout_file = Io.File.writer(.stdout(), init.io, &out_buf);
    const stdout = &stdout_file.interface;

    var err_buf: [2048]u8 = undefined;
    var stderr_file = Io.File.writer(.stderr(), init.io, &err_buf);
    const stderr = &stderr_file.interface;

    if (args.len < 2 or std.mem.eql(u8, args[1], "--help") or std.mem.eql(u8, args[1], "-h")) {
        try stdout.writeAll(usage_text);
        try stdout.flush();
        return;
    }

    const subcmd = args[1];
    var password: ?[]const u8 = null;
    var output_dir_path: []const u8 = ".";
    var long_list = false;
    var overwrite: unrar.OverwriteMode = .fail;
    var flatten = false;
    var keep_broken = false;
    var allow_symlinks = true;
    var max_dict: u64 = 512 * 1024 * 1024;
    var threads: u32 = 1;
    var positionals: std.ArrayList([]const u8) = .empty;
    defer positionals.deinit(init.gpa);

    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--password") or std.mem.eql(u8, arg, "-p")) {
            if (i + 1 >= args.len) return failCli(stderr, "missing value for --password");
            i += 1;
            password = args[i];
        } else if (std.mem.eql(u8, arg, "--output") or std.mem.eql(u8, arg, "-o")) {
            if (i + 1 >= args.len) return failCli(stderr, "missing value for --output");
            i += 1;
            output_dir_path = args[i];
        } else if (std.mem.eql(u8, arg, "--long") or std.mem.eql(u8, arg, "-l")) {
            long_list = true;
        } else if (std.mem.eql(u8, arg, "--overwrite")) {
            overwrite = .overwrite;
        } else if (std.mem.eql(u8, arg, "--skip")) {
            overwrite = .skip;
        } else if (std.mem.eql(u8, arg, "--flat")) {
            flatten = true;
        } else if (std.mem.eql(u8, arg, "--keep-broken")) {
            keep_broken = true;
        } else if (std.mem.eql(u8, arg, "--no-symlinks")) {
            allow_symlinks = false;
        } else if (std.mem.eql(u8, arg, "--max-dict")) {
            if (i + 1 >= args.len) return failCli(stderr, "missing value for --max-dict");
            i += 1;
            max_dict = std.fmt.parseInt(u64, args[i], 10) catch
                return failCli(stderr, "invalid integer for --max-dict");
        } else if (std.mem.eql(u8, arg, "--threads") or std.mem.eql(u8, arg, "-j")) {
            if (i + 1 >= args.len) return failCli(stderr, "missing value for --threads");
            i += 1;
            threads = std.fmt.parseInt(u32, args[i], 10) catch
                return failCli(stderr, "invalid integer for --threads");
        } else {
            try positionals.append(init.gpa, arg);
        }
    }

    if (positionals.items.len < 1) {
        return failCli(stderr, "missing <archive.rar> path");
    }

    const archive_path = positionals.items[0];
    const filter_paths = positionals.items[1..];

    var arc = unrar.Archive.openPath(init.gpa, init.io, archive_path, .{
        .password = password,
        .max_dict_size = max_dict,
        .threads = threads,
    }) catch |err| {
        try stderr.print("error opening '{s}': {t}\n", .{ archive_path, err });
        try stderr.flush();
        std.process.exit(1);
    };
    defer arc.deinit();

    if (std.mem.eql(u8, subcmd, "list")) {
        while (try arc.next()) |entry| {
            if (!unrar.extract.entryMatchesFilters(entry.name, filter_paths)) continue;
            if (long_list) {
                const kind: u8 = if (entry.is_dir) 'd' else if (entry.redir_type != .none) 'l' else '-';
                const enc: u8 = if (entry.is_encrypted) '*' else ' ';
                try stdout.print("{c}{c} {d:>12}  m{d}  {s}\n", .{
                    kind,
                    enc,
                    entry.unp_size,
                    entry.method,
                    entry.name,
                });
            } else {
                try stdout.print("{s}\n", .{entry.name});
            }
        }
        try stdout.flush();
    } else if (std.mem.eql(u8, subcmd, "test")) {
        var discard_buf: [4096]u8 = undefined;
        var discard = Io.Writer.Discarding.init(&discard_buf);
        var count: usize = 0;
        while (try arc.next()) |entry| {
            if (!unrar.extract.entryMatchesFilters(entry.name, filter_paths)) {
                try arc.skipCurrent();
                continue;
            }
            try arc.extractCurrent(&discard.writer);
            count += 1;
        }
        try stdout.print("OK ({d} entries verified)\n", .{count});
        try stdout.flush();
    } else if (std.mem.eql(u8, subcmd, "extract")) {
        const dest_dir = try Io.Dir.cwd().createDirPathOpen(init.io, output_dir_path, .{});
        defer dest_dir.close(init.io);

        const stats = arc.extractToDir(init.io, dest_dir, .{
            .overwrite = overwrite,
            .flatten_paths = flatten,
            .keep_broken = keep_broken,
            .allow_symlinks = allow_symlinks,
            .filter_paths = filter_paths,
        }) catch |err| {
            try stderr.print("extraction failed: {t}\n", .{err});
            try stderr.flush();
            std.process.exit(1);
        };
        try stdout.print("Extracted {d} files, {d} dirs, {d} links ({d} skipped)\n", .{
            stats.files_extracted,
            stats.dirs_created,
            stats.links_created,
            stats.entries_skipped,
        });
        try stdout.flush();
    } else if (std.mem.eql(u8, subcmd, "cat")) {
        if (filter_paths.len < 1) {
            return failCli(stderr, "usage: unrar cat [--password <pw>] <archive.rar> <entry-path>");
        }
        const target_entry = filter_paths[0];
        var found = false;
        while (try arc.next()) |entry| {
            if (std.mem.eql(u8, entry.name, target_entry)) {
                try arc.extractCurrent(stdout);
                try stdout.flush();
                found = true;
                break;
            }
            try arc.skipCurrent();
        }
        if (!found) {
            return failCli(stderr, "entry not found in archive");
        }
    } else if (std.mem.eql(u8, subcmd, "comment")) {
        if (try arc.readComment()) |cmt| {
            try stdout.writeAll(cmt);
            if (cmt.len == 0 or cmt[cmt.len - 1] != '\n') {
                try stdout.writeAll("\n");
            }
            try stdout.flush();
        }
    } else {
        return failCli(stderr, "unknown subcommand (expected: list, test, extract, cat, comment)");
    }
}

fn failCli(stderr: *Io.Writer, msg: []const u8) !void {
    try stderr.print("error: {s}\n", .{msg});
    try stderr.flush();
    std.process.exit(1);
}

test "cli module imports unrar cleanly" {
    try std.testing.expectEqual(@as(usize, 32), unrar.blake2sp.digest_length);
}
