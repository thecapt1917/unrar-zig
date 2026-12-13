//! RAR 3.x (`RARFMT15`, `Rar!\x1a\x07\x00`) header parser, `encname` Unicode
//! filename decoder, DOS/exttime timestamps, and `-hp` AES-128-CBC header reader
//! (`arcread.cpp`, `encname.cpp`, `headers.hpp`, `timefn.cpp`).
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
const bit_reader = @import("bit_reader.zig");
const crypto = @import("crypto.zig");
const rar5 = @import("rar5_headers.zig");

pub const signature = [7]u8{ 'R', 'a', 'r', '!', 0x1a, 0x07, 0x00 };
pub const short_block_size: usize = 7;
pub const main_head_size: usize = 13;
pub const file_head_size: usize = 32;
pub const comm_head_size: usize = 13;

// RAR 3.x header type bytes
pub const head3_mark: u8 = 0x72;
pub const head3_main: u8 = 0x73;
pub const head3_file: u8 = 0x74;
pub const head3_cmt: u8 = 0x75;
pub const head3_av: u8 = 0x76;
pub const head3_oldservice: u8 = 0x77;
pub const head3_protect: u8 = 0x78;
pub const head3_sign: u8 = 0x79;
pub const head3_service: u8 = 0x7a;
pub const head3_endarc: u8 = 0x7b;

// Main header flags
pub const mhd_volume: u16 = 0x0001;
pub const mhd_comment: u16 = 0x0002;
pub const mhd_lock: u16 = 0x0004;
pub const mhd_solid: u16 = 0x0008;
pub const mhd_new_numbering: u16 = 0x0010;
pub const mhd_protect: u16 = 0x0040;
pub const mhd_password: u16 = 0x0080;
pub const mhd_first_volume: u16 = 0x0100;

// File header flags
pub const lhd_split_before: u16 = 0x0001;
pub const lhd_split_after: u16 = 0x0002;
pub const lhd_password: u16 = 0x0004;
pub const lhd_comment: u16 = 0x0008;
pub const lhd_solid: u16 = 0x0010;
pub const lhd_window_mask: u16 = 0x00e0;
pub const lhd_directory: u16 = 0x00e0;
pub const lhd_large: u16 = 0x0100;
pub const lhd_unicode: u16 = 0x0200;
pub const lhd_salt: u16 = 0x0400;
pub const lhd_version: u16 = 0x0800;
pub const lhd_exttime: u16 = 0x1000;
pub const skip_if_unknown: u16 = 0x4000;
pub const long_block: u16 = 0x8000;

// End of archive flags
pub const earc_next_volume: u16 = 0x0001;
pub const earc_data_crc: u16 = 0x0002;
pub const earc_rev_space: u16 = 0x0004;
pub const earc_vol_number: u16 = 0x0008;

// Service subheader flags (stored in FileAttr)
pub const subhead_flags_cmt_unicode: u32 = 0x0000_0001;

pub const Header3Type = enum {
    main,
    file,
    service,
    endarc,
    cmt,
    protect,
    old_service,
    unknown,

    pub fn fromByte(b: u8) Header3Type {
        return switch (b) {
            head3_main => .main,
            head3_file => .file,
            head3_service => .service,
            head3_endarc => .endarc,
            head3_cmt => .cmt,
            head3_protect => .protect,
            head3_oldservice => .old_service,
            else => .unknown,
        };
    }
};

pub const MainHeader3 = struct {
    is_volume: bool = false,
    is_solid: bool = false,
    is_locked: bool = false,
    is_protected: bool = false,
    headers_encrypted: bool = false,
    first_volume: bool = false,
    new_numbering: bool = false,
    comment_in_header: bool = false,
};

pub const FileHeader3 = struct {
    is_service: bool,
    name: []u8, // owned by caller/Archive name_buf
    pack_size: u64,
    unp_size: u64,
    unp_size_unknown: bool,
    is_dir: bool,
    is_solid: bool,
    is_encrypted: bool,
    split_before: bool,
    split_after: bool,
    file_attr: u32,
    host_os: rar5.HostOs,
    unp_ver: u8,
    method: u3,
    win_size: u64,
    crc32: u32,
    salt: ?[crypto.salt30_len]u8 = null,
    mtime_ns: ?i96 = null,
    ctime_ns: ?i96 = null,
    atime_ns: ?i96 = null,
    redir_type: rar5.RedirType = .none,
};

pub const EndArcHeader3 = struct {
    next_volume: bool = false,
    vol_number: ?u16 = null,
    arc_data_crc: ?u32 = null,
};

pub const ParsedBlock3 = struct {
    header_type: Header3Type,
    raw_type: u8,
    flags: u16,
    head_size: u16,
    data_size: u64,
    payload: union(Header3Type) {
        main: MainHeader3,
        file: FileHeader3,
        service: FileHeader3,
        endarc: EndArcHeader3,
        cmt: void,
        protect: void,
        old_service: void,
        unknown: void,
    },
};

/// Decodes a RAR 3.x interleaved ASCII + `EncName` Unicode filename into UTF-8
/// (`encname.cpp:14-77`).
pub fn decodeEncName(
    allocator: Allocator,
    ascii_name: []const u8,
    enc_name: []const u8,
) Allocator.Error![]u8 {
    var utf16: std.ArrayList(u16) = .empty;
    defer utf16.deinit(allocator);

    var enc_pos: usize = 0;
    const high_byte: u16 = if (enc_pos < enc_name.len) blk: {
        const b = enc_name[enc_pos];
        enc_pos += 1;
        break :blk @as(u16, b) << 8;
    } else 0;

    var flags: u8 = 0;
    var flag_bits: u4 = 0;

    while (enc_pos < enc_name.len) {
        if (flag_bits == 0) {
            flags = enc_name[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        const mode: u2 = @truncate(flags >> 6);
        switch (mode) {
            0 => {
                if (enc_pos >= enc_name.len) break;
                try utf16.append(allocator, enc_name[enc_pos]);
                enc_pos += 1;
            },
            1 => {
                if (enc_pos >= enc_name.len) break;
                try utf16.append(allocator, @as(u16, enc_name[enc_pos]) | high_byte);
                enc_pos += 1;
            },
            2 => {
                if (enc_pos + 1 >= enc_name.len) break;
                const lo: u16 = enc_name[enc_pos];
                const hi: u16 = enc_name[enc_pos + 1];
                try utf16.append(allocator, lo | (hi << 8));
                enc_pos += 2;
            },
            3 => {
                if (enc_pos >= enc_name.len) break;
                const len_byte = enc_name[enc_pos];
                enc_pos += 1;
                if ((len_byte & 0x80) != 0) {
                    if (enc_pos >= enc_name.len) break;
                    const correction: u8 = enc_name[enc_pos];
                    enc_pos += 1;
                    var count: usize = (len_byte & 0x7f) + 2;
                    while (count > 0 and utf16.items.len < ascii_name.len) : (count -= 1) {
                        const lo: u8 = ascii_name[utf16.items.len] +% correction;
                        try utf16.append(allocator, @as(u16, lo) | high_byte);
                    }
                } else {
                    var count: usize = @as(usize, len_byte) + 2;
                    while (count > 0 and utf16.items.len < ascii_name.len) : (count -= 1) {
                        try utf16.append(allocator, ascii_name[utf16.items.len]);
                    }
                }
            },
        }
        flags <<= 2;
        flag_bits -= 2;
    }

    if (utf16.items.len == 0) {
        return allocator.dupe(u8, ascii_name);
    }

    return std.unicode.utf16LeToUtf8Alloc(allocator, utf16.items) catch
        allocator.dupe(u8, ascii_name);
}

/// Converts a 32-bit MS-DOS packed date/time into Unix epoch nanoseconds (UTC approximation).
pub fn dosTimeToUnixNs(dos_time: u32) ?i96 {
    if (dos_time == 0) return null;
    const sec: u32 = (dos_time & 0x1f) * 2;
    const min: u32 = (dos_time >> 5) & 0x3f;
    const hour: u32 = (dos_time >> 11) & 0x1f;
    const day: u32 = (dos_time >> 16) & 0x1f;
    const month: u32 = (dos_time >> 21) & 0x0f;
    const year: u32 = ((dos_time >> 25) & 0x7f) + 1980;
    if (month < 1 or month > 12 or day < 1 or day > 31) return null;

    // Civil date to days since 1970-01-01 (Howard Hinnant algorithm)
    const y: i64 = @as(i64, year) - @as(i64, if (month <= 2) 1 else 0);
    const era: i64 = @divFloor(y, 400);
    const yoe: i64 = y - era * 400;
    const m: i64 = @intCast(month);
    const d: i64 = @intCast(day);
    const doy: i64 = @divTrunc(153 * (m + (if (m > 2) @as(i64, -3) else 9)) + 2, 5) + d - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    const days_since_epoch: i64 = era * 146097 + doe - 719468;

    const total_secs: i64 = days_since_epoch * 86400 +
        @as(i64, hour) * 3600 +
        @as(i64, min) * 60 +
        @as(i64, sec);
    return @as(i96, total_secs) * 1_000_000_000;
}

/// Reads and optionally AES-128-CBC decrypts the next RAR 3.x block header from `reader`
/// into `scratch_buf`, returning `false` on clean EOF.
pub fn readRawBlock30(
    allocator: Allocator,
    reader: *Io.Reader,
    scratch_buf: *std.ArrayList(u8),
    decrypt_password: ?[]const u8,
) rar5.HeaderError!bool {
    if (decrypt_password) |pwd| {
        const first_salt_byte = reader.takeByte() catch |err| switch (err) {
            error.EndOfStream => return false,
            else => |e| return e,
        };
        var salt: [crypto.salt30_len]u8 = undefined;
        salt[0] = first_salt_byte;
        reader.readSliceAll(salt[1..]) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };

        var derived = try crypto.deriveRar3Key(pwd, &salt);
        defer derived.wipe();
        var dec = crypto.AesCbcDecryptor.initAes128(derived.key, derived.iv);

        var first_blk: [crypto.block_size]u8 = undefined;
        reader.readSliceAll(&first_blk) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };
        try dec.decryptInPlace(&first_blk);

        const head_size: usize = std.mem.readInt(u16, first_blk[5..7], .little);
        if (head_size < short_block_size) return error.BadPassword;

        const aligned_size: usize = (head_size + crypto.block_mask) & ~crypto.block_mask;
        try scratch_buf.resize(allocator, aligned_size);
        @memcpy(scratch_buf.items[0..crypto.block_size], &first_blk);

        if (aligned_size > crypto.block_size) {
            reader.readSliceAll(scratch_buf.items[crypto.block_size..aligned_size]) catch |err| switch (err) {
                error.EndOfStream => return error.UnexpectedEndOfArchive,
                else => |e| return e,
            };
            try dec.decryptInPlace(scratch_buf.items[crypto.block_size..aligned_size]);
        }

        try scratch_buf.resize(allocator, head_size);
        const expected_crc = std.mem.readInt(u16, scratch_buf.items[0..2], .little);
        const actual_crc: u16 = @truncate(std.hash.Crc32.hash(scratch_buf.items[2..head_size]));
        if (expected_crc != actual_crc) return error.BadPassword;
        return true;
    }

    const first_byte = reader.takeByte() catch |err| switch (err) {
        error.EndOfStream => return false,
        else => |e| return e,
    };

    var prefix: [short_block_size]u8 = undefined;
    prefix[0] = first_byte;
    reader.readSliceAll(prefix[1..]) catch |err| switch (err) {
        error.EndOfStream => return error.UnexpectedEndOfArchive,
        else => |e| return e,
    };

    const head_size: usize = std.mem.readInt(u16, prefix[5..7], .little);
    if (head_size < short_block_size) return error.MalformedHeader;

    try scratch_buf.resize(allocator, head_size);
    @memcpy(scratch_buf.items[0..short_block_size], &prefix);
    if (head_size > short_block_size) {
        reader.readSliceAll(scratch_buf.items[short_block_size..head_size]) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };
    }

    const raw_type = scratch_buf.items[2];
    const expected_crc = std.mem.readInt(u16, scratch_buf.items[0..2], .little);
    const actual_crc: u16 = @truncate(std.hash.Crc32.hash(scratch_buf.items[2..head_size]));
    if (expected_crc != actual_crc and raw_type != head3_sign and raw_type != head3_av) {
        return error.BadHeaderCrc;
    }
    return true;
}

/// Parses a verified RAR 3.x header buffer (`raw_header[0..head_size]`).
/// For `.file` and `.service` blocks, `name_out` receives the owned UTF-8 filename.
pub fn parseBlock30(
    allocator: Allocator,
    raw_header: []const u8,
) rar5.HeaderError!ParsedBlock3 {
    if (raw_header.len < short_block_size) return error.MalformedHeader;

    var r = bit_reader.RawReader.init(raw_header);
    _ = try r.get2(); // head_crc (verified in readRawBlock30)
    const raw_type = try r.get1();
    const flags = try r.get2();
    const head_size = try r.get2();
    const htype = Header3Type.fromByte(raw_type);

    switch (htype) {
        .main => {
            if (r.remaining() >= 6) {
                _ = try r.get2(); // HighPosAV
                _ = try r.get4(); // PosAV
            }
            return .{
                .header_type = .main,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = 0,
                .payload = .{ .main = .{
                    .is_volume = (flags & mhd_volume) != 0,
                    .is_solid = (flags & mhd_solid) != 0,
                    .is_locked = (flags & mhd_lock) != 0,
                    .is_protected = (flags & mhd_protect) != 0,
                    .headers_encrypted = (flags & mhd_password) != 0,
                    .first_volume = (flags & mhd_first_volume) != 0,
                    .new_numbering = (flags & mhd_new_numbering) != 0,
                    .comment_in_header = (flags & mhd_comment) != 0,
                } },
            };
        },
        .file, .service => {
            const is_service = (htype == .service);
            const low_pack: u64 = try r.get4();
            const low_unp: u64 = try r.get4();
            const raw_host_os = try r.get1();
            const file_crc = try r.get4();
            const dos_time = try r.get4();
            const unp_ver = try r.get1();
            const raw_method = try r.get1();
            const name_size: usize = try r.get2();
            const file_attr = try r.get4();

            var high_pack: u64 = 0;
            var high_unp: u64 = 0;
            var unp_unknown = false;
            if ((flags & lhd_large) != 0) {
                high_pack = try r.get4();
                high_unp = try r.get4();
                unp_unknown = (low_unp == 0xffff_ffff and high_unp == 0xffff_ffff);
            } else {
                unp_unknown = (low_unp == 0xffff_ffff);
            }

            const pack_size: u64 = low_pack | (high_pack << 32);
            const unp_size: u64 = low_unp | (high_unp << 32);

            if (name_size > rar5.max_path_size or name_size > r.remaining()) {
                return error.PathTooLong;
            }
            const raw_name = try r.getBytes(name_size);

            const utf8_name: []u8 = if (!is_service and (flags & lhd_unicode) != 0) blk: {
                if (std.mem.findScalar(u8, raw_name, 0)) |nul_pos| {
                    if (nul_pos + 1 < raw_name.len) {
                        break :blk try decodeEncName(allocator, raw_name[0..nul_pos], raw_name[nul_pos + 1 ..]);
                    }
                    break :blk try allocator.dupe(u8, raw_name[0..nul_pos]);
                }
                break :blk try allocator.dupe(u8, raw_name);
            } else try allocator.dupe(u8, raw_name);
            errdefer allocator.free(utf8_name);

            // Service headers may have extra subdata between name and salt
            if (is_service) {
                const salt_bytes: usize = if ((flags & lhd_salt) != 0) crypto.salt30_len else 0;
                if (r.remaining() > salt_bytes) {
                    const skip_sub = r.remaining() - salt_bytes;
                    _ = try r.getBytes(skip_sub);
                }
            }

            var salt: ?[crypto.salt30_len]u8 = null;
            if ((flags & lhd_salt) != 0 and r.remaining() >= crypto.salt30_len) {
                var s: [crypto.salt30_len]u8 = undefined;
                try r.copyBytes(&s);
                salt = s;
            }

            var mtime_ns = dosTimeToUnixNs(dos_time);
            var ctime_ns: ?i96 = null;
            var atime_ns: ?i96 = null;
            if ((flags & lhd_exttime) != 0 and r.remaining() >= 2) {
                const ext_flags = try r.get2();
                const targets = [3]*?i96{ &mtime_ns, &ctime_ns, &atime_ns };
                var idx: usize = 0;
                while (idx < 3) : (idx += 1) {
                    const shift: u4 = @intCast((3 - idx) * 4);
                    const rmode: u16 = (ext_flags >> shift) & 0x0f;
                    if ((rmode & 8) == 0) continue;
                    if (idx != 0) {
                        if (r.remaining() < 4) break;
                        targets[idx].* = dosTimeToUnixNs(try r.get4());
                    }
                    if ((rmode & 4) != 0 and targets[idx].* != null) {
                        targets[idx].*.? += 1_000_000_000;
                    }
                    const count: usize = rmode & 3;
                    var rem_100ns: u32 = 0;
                    var j: usize = 0;
                    while (j < count and r.remaining() > 0) : (j += 1) {
                        const b: u32 = try r.get1();
                        const bshift: u5 = @intCast((j + 3 - count) * 8);
                        rem_100ns |= b << bshift;
                    }
                    if (targets[idx].* != null) {
                        targets[idx].*.? += @as(i96, rem_100ns) * 100;
                    }
                }
            }

            const is_dir = (flags & lhd_window_mask) == lhd_directory;
            const win_shift: u6 = @intCast((flags & lhd_window_mask) >> 5);
            const win_size: u64 = if (is_dir) 0 else (@as(u64, 0x10000) << win_shift);
            const method_val: u3 = if (raw_method >= 0x30 and raw_method <= 0x35)
                @intCast(raw_method - 0x30)
            else
                7;

            const host_os: rar5.HostOs = switch (raw_host_os) {
                3, 5 => .unix,
                0, 1, 2, 4 => .windows,
                else => .unknown,
            };
            const redir_type: rar5.RedirType = if (raw_host_os == 3 and (file_attr & 0xf000) == 0xa000)
                .unix_symlink
            else
                .none;

            const fh = FileHeader3{
                .is_service = is_service,
                .name = utf8_name,
                .pack_size = pack_size,
                .unp_size = unp_size,
                .unp_size_unknown = unp_unknown,
                .is_dir = is_dir,
                .is_solid = (!is_service) and ((flags & lhd_solid) != 0),
                .is_encrypted = (flags & lhd_password) != 0,
                .split_before = (flags & lhd_split_before) != 0,
                .split_after = (flags & lhd_split_after) != 0,
                .file_attr = file_attr,
                .host_os = host_os,
                .unp_ver = unp_ver,
                .method = method_val,
                .win_size = win_size,
                .crc32 = file_crc,
                .salt = salt,
                .mtime_ns = mtime_ns,
                .ctime_ns = ctime_ns,
                .atime_ns = atime_ns,
                .redir_type = redir_type,
            };

            return .{
                .header_type = htype,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = pack_size,
                .payload = if (is_service) .{ .service = fh } else .{ .file = fh },
            };
        },
        .endarc => {
            var ea = EndArcHeader3{
                .next_volume = (flags & earc_next_volume) != 0,
            };
            if ((flags & earc_data_crc) != 0 and r.remaining() >= 4) {
                ea.arc_data_crc = try r.get4();
            }
            if ((flags & earc_vol_number) != 0 and r.remaining() >= 2) {
                ea.vol_number = try r.get2();
            }
            return .{
                .header_type = .endarc,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = 0,
                .payload = .{ .endarc = ea },
            };
        },
        .protect, .old_service => {
            const ds: u64 = if (r.remaining() >= 4) try r.get4() else 0;
            return .{
                .header_type = htype,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = ds,
                .payload = if (htype == .protect) .{ .protect = {} } else .{ .old_service = {} },
            };
        },
        .cmt => {
            return .{
                .header_type = .cmt,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = 0,
                .payload = .{ .cmt = {} },
            };
        },
        .unknown => {
            const ds: u64 = if ((flags & long_block) != 0 and r.remaining() >= 4) try r.get4() else 0;
            return .{
                .header_type = .unknown,
                .raw_type = raw_type,
                .flags = flags,
                .head_size = head_size,
                .data_size = ds,
                .payload = .{ .unknown = {} },
            };
        },
    }
}

test "decodeEncName decodes ASCII RLE and UTF-16 high-byte modes into UTF-8" {
    // Target: "abé" (U+0061, U+0062, U+00E9). HighByte = 0x00.
    // Flags byte: mode 3 (copy 2 ASCII bytes from ascii_name, len=0 -> +2=2), mode 0 (literal 0xe9)
    // Flags = (3 << 6) | (0 << 4) = 0xc0
    const enc = [_]u8{ 0x00, 0xc0, 0x00, 0xe9 };
    const out = try decodeEncName(testing.allocator, "ab?", &enc);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("ab\xc3\xa9", out);
}

test "parseBlock30 parses RAR3 file header with LHD_LARGE and LHD_SALT" {
    var hdr: [56]u8 = @splat(0);
    hdr[2] = head3_file;
    const flags: u16 = lhd_large | lhd_salt | 0x0080; // 1 MiB window (shift 4 -> 0x10000 << 4 = 1 MiB)
    std.mem.writeInt(u16, hdr[3..5], flags, .little);
    std.mem.writeInt(u16, hdr[5..7], @intCast(hdr.len), .little);
    std.mem.writeInt(u32, hdr[7..11], 100, .little); // low pack
    std.mem.writeInt(u32, hdr[11..15], 200, .little); // low unp
    hdr[15] = 3; // HOST_UNIX
    std.mem.writeInt(u32, hdr[16..20], 0x1234_5678, .little); // crc32
    std.mem.writeInt(u32, hdr[20..24], 0, .little); // dos time
    hdr[24] = 29; // UnpVer = 29 (RAR 3.x)
    hdr[25] = 0x33; // method 3
    std.mem.writeInt(u16, hdr[26..28], 8, .little); // name size = 8
    std.mem.writeInt(u32, hdr[28..32], 0o100644, .little);
    std.mem.writeInt(u32, hdr[32..36], 1, .little); // high pack = 1 << 32
    std.mem.writeInt(u32, hdr[36..40], 2, .little); // high unp = 2 << 32
    @memcpy(hdr[40..48], "test.bin");
    @memcpy(hdr[48..56], &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const crc16: u16 = @truncate(std.hash.Crc32.hash(hdr[2..]));
    std.mem.writeInt(u16, hdr[0..2], crc16, .little);

    const parsed = try parseBlock30(testing.allocator, &hdr);
    const fh = parsed.payload.file;
    defer testing.allocator.free(fh.name);

    try testing.expectEqualStrings("test.bin", fh.name);
    try testing.expectEqual(@as(u64, (1 << 32) | 100), fh.pack_size);
    try testing.expectEqual(@as(u64, (2 << 32) | 200), fh.unp_size);
    try testing.expectEqual(@as(u64, 1024 * 1024), fh.win_size);
    try testing.expectEqual(@as(u3, 3), fh.method);
    try testing.expectEqual(@as(u8, 29), fh.unp_ver);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, &fh.salt.?);
}
