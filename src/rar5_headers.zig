//! RAR 5.0 / 7.0 block & extra-record parser (`headers5.hpp`, `arcread.cpp`).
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
const blake2sp = @import("blake2sp.zig");

pub const signature = [8]u8{ 'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00 };
pub const rar3_signature = [7]u8{ 'R', 'a', 'r', '!', 0x1a, 0x07, 0x00 };
pub const min_block_size: usize = 7;
pub const max_header_size: usize = 0x20_0000; // 2 MiB (MAX_HEADER_SIZE_RAR5)
pub const max_path_size: usize = 0x1_0000; // MAXPATHSIZE
pub const unpack_max_dict: u64 = 0x10_0000_0000; // 64 GiB (UNPACK_MAX_DICT)
const win_to_unix_ns_shift: i96 = 11_644_473_600_000_000_000;

// Common RAR 5.0 block flags
pub const hfl_extra: u64 = 0x0001;
pub const hfl_data: u64 = 0x0002;
pub const hfl_skip_if_unknown: u64 = 0x0004;
pub const hfl_split_before: u64 = 0x0008;
pub const hfl_split_after: u64 = 0x0010;
pub const hfl_child: u64 = 0x0020;
pub const hfl_inherited: u64 = 0x0040;

// Main archive header flags
pub const mhfl_volume: u64 = 0x0001;
pub const mhfl_volnumber: u64 = 0x0002;
pub const mhfl_solid: u64 = 0x0004;
pub const mhfl_protect: u64 = 0x0008;
pub const mhfl_lock: u64 = 0x0010;

// File / service header flags
pub const fhfl_directory: u64 = 0x0001;
pub const fhfl_utime: u64 = 0x0002;
pub const fhfl_crc32: u64 = 0x0004;
pub const fhfl_unp_unknown: u64 = 0x0008;

// End of archive header flags
pub const ehfl_next_volume: u64 = 0x0001;

// Archive encryption header flags
pub const chfl_pswcheck: u64 = 0x0001;

// Extra record tags (Main)
const mhextra_locator: u64 = 0x01;
const mhextra_metadata: u64 = 0x02;
const mhextra_locator_qlist: u64 = 0x01;
const mhextra_locator_rr: u64 = 0x02;
const mhextra_metadata_name: u64 = 0x01;
const mhextra_metadata_ctime: u64 = 0x02;
const mhextra_metadata_unixtime: u64 = 0x04;
const mhextra_metadata_unix_ns: u64 = 0x08;

// Extra record tags (File / Service)
const fhextra_crypt: u64 = 0x01;
const fhextra_hash: u64 = 0x02;
const fhextra_htime: u64 = 0x03;
const fhextra_version: u64 = 0x04;
const fhextra_redir: u64 = 0x05;
const fhextra_uowner: u64 = 0x06;
const fhextra_subdata: u64 = 0x07;

const fhextra_crypt_pswcheck: u64 = 0x01;
const fhextra_crypt_hashmac: u64 = 0x02;
const fhextra_hash_blake2: u64 = 0x00;
const fhextra_htime_unixtime: u64 = 0x01;
const fhextra_htime_mtime: u64 = 0x02;
const fhextra_htime_ctime: u64 = 0x04;
const fhextra_htime_atime: u64 = 0x08;
const fhextra_htime_unix_ns: u64 = 0x10;
const fhextra_redir_dir: u64 = 0x01;
const fhextra_uowner_uname: u64 = 0x01;
const fhextra_uowner_gname: u64 = 0x02;
const fhextra_uowner_numuid: u64 = 0x04;
const fhextra_uowner_numgid: u64 = 0x08;

// File compression info bitmask
const fci_solid: u64 = 0x0000_0040;
const fci_rar5_compat: u64 = 0x0010_0000;

pub const HeaderError = error{
    UnexpectedEndOfArchive,
    BadHeaderCrc,
    MalformedHeader,
    HeaderTooLarge,
    PathTooLong,
} || bit_reader.ReadError || crypto.CryptoError || Allocator.Error || Io.Reader.Error;

pub const HeaderType = enum {
    main,
    file,
    service,
    crypt,
    endarc,
    unknown,

    pub fn fromInt(v: u64) HeaderType {
        return switch (v) {
            1 => .main,
            2 => .file,
            3 => .service,
            4 => .crypt,
            5 => .endarc,
            else => .unknown,
        };
    }
};

pub const HostOs = enum {
    windows,
    unix,
    unknown,

    pub fn fromRar5(v: u64) HostOs {
        return switch (v) {
            0 => .windows,
            1 => .unix,
            else => .unknown,
        };
    }
};

pub const RedirType = enum {
    none,
    unix_symlink,
    win_symlink,
    junction,
    hardlink,
    file_copy,
    unknown,

    pub fn fromInt(v: u64) RedirType {
        return switch (v) {
            0 => .none,
            1 => .unix_symlink,
            2 => .win_symlink,
            3 => .junction,
            4 => .hardlink,
            5 => .file_copy,
            else => .unknown,
        };
    }
};

pub const BaseBlock = struct {
    head_crc: u32,
    header_type: HeaderType,
    flags: u64,
    header_size: usize,
    extra_size: usize,
    data_size: u64,

    pub fn skipIfUnknown(self: BaseBlock) bool {
        return (self.flags & hfl_skip_if_unknown) != 0;
    }

    pub fn splitBefore(self: BaseBlock) bool {
        return (self.flags & hfl_split_before) != 0;
    }

    pub fn splitAfter(self: BaseBlock) bool {
        return (self.flags & hfl_split_after) != 0;
    }
};

pub const CryptHeader = struct {
    lg2_count: u8,
    salt: [crypto.salt50_len]u8,
    use_psw_check: bool,
    psw_check: [crypto.psw_check_len]u8 = @splat(0),
};

pub const MainHeader = struct {
    is_volume: bool = false,
    vol_number: u64 = 0,
    is_solid: bool = false,
    is_protected: bool = false,
    is_locked: bool = false,
    qopen_offset: ?u64 = null,
    rr_offset: ?u64 = null,
    orig_name: ?[]const u8 = null,
    orig_ctime_ns: ?i96 = null,
};

pub const FileCryptInfo = struct {
    lg2_count: u8,
    salt: [crypto.salt50_len]u8,
    iv: [crypto.iv_len]u8,
    use_psw_check: bool,
    use_hash_mac: bool,
    psw_check: [crypto.psw_check_len]u8 = @splat(0),
};

pub const FileHeader = struct {
    is_service: bool,
    name: []const u8,
    pack_size: u64,
    unp_size: u64,
    unp_size_unknown: bool,
    is_dir: bool,
    is_solid: bool,
    split_before: bool,
    split_after: bool,
    inherited: bool,
    sub_block: bool,
    file_attr: u64,
    host_os: HostOs,
    method: u3,
    unp_ver: u16, // 50, 70, or 9999 (unknown)
    win_size: u64,
    crc32: ?u32 = null,
    blake2sp: ?[blake2sp.digest_length]u8 = null,
    mtime_ns: ?i96 = null,
    ctime_ns: ?i96 = null,
    atime_ns: ?i96 = null,
    version_num: ?u64 = null,
    redir_type: RedirType = .none,
    redir_dir_target: bool = false,
    redir_target: ?[]const u8 = null,
    unix_uname: ?[]const u8 = null,
    unix_gname: ?[]const u8 = null,
    unix_uid: ?u64 = null,
    unix_gid: ?u64 = null,
    sub_data: ?[]const u8 = null,
    crypt: ?FileCryptInfo = null,
};

pub const EndArcHeader = struct {
    next_volume: bool = false,
};

pub const ParsedBlock = struct {
    base: BaseBlock,
    payload: union(HeaderType) {
        main: MainHeader,
        file: FileHeader,
        service: FileHeader,
        crypt: CryptHeader,
        endarc: EndArcHeader,
        unknown: void,
    },
};

fn winFiletimeToUnixNs(win_ticks_100ns: u64) i96 {
    return (@as(i96, win_ticks_100ns) * 100) - win_to_unix_ns_shift;
}

/// Reads and decrypts (if `header_key != null`) the next raw RAR 5.0 block header
/// from `reader` into `scratch_buf`, returning `false` on clean EOF at block start.
/// Note: Slices inside the subsequently parsed block borrow directly from `scratch_buf.items`.
pub fn readRawBlock50(
    allocator: Allocator,
    reader: *Io.Reader,
    scratch_buf: *std.ArrayList(u8),
    header_key: ?[32]u8,
) HeaderError!bool {
    if (header_key) |key| {
        const first_iv_byte = reader.takeByte() catch |err| switch (err) {
            error.EndOfStream => return false,
            else => |e| return e,
        };
        var iv: [crypto.iv_len]u8 = undefined;
        iv[0] = first_iv_byte;
        reader.readSliceAll(iv[1..]) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };

        var dec = crypto.AesCbcDecryptor.initAes256(key, iv);

        var first_block: [crypto.block_size]u8 = undefined;
        reader.readSliceAll(&first_block) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };
        try dec.decryptInPlace(&first_block);

        // Header size vint is at most 3 bytes in RAR5 (MAX_HEADER_SIZE_RAR5 = 2 MiB)
        const size_vint = bit_reader.decodeVint(first_block[4..8]) catch return error.BadPassword;
        if (size_vint.value == 0 or size_vint.len > 3 or size_vint.value > max_header_size) {
            return error.BadPassword;
        }
        const block_body_size: usize = @intCast(size_vint.value);
        const header_size: usize = 4 + size_vint.len + block_body_size;
        if (header_size < min_block_size or header_size > max_header_size) {
            return error.BadPassword;
        }

        const aligned_size: usize = (header_size + crypto.block_mask) & ~crypto.block_mask;
        try scratch_buf.resize(allocator, aligned_size);
        @memcpy(scratch_buf.items[0..crypto.block_size], &first_block);

        if (aligned_size > crypto.block_size) {
            reader.readSliceAll(scratch_buf.items[crypto.block_size..aligned_size]) catch |err| switch (err) {
                error.EndOfStream => return error.UnexpectedEndOfArchive,
                else => |e| return e,
            };
            try dec.decryptInPlace(scratch_buf.items[crypto.block_size..aligned_size]);
        }

        try scratch_buf.resize(allocator, header_size);
        const expected_crc = std.mem.readInt(u32, scratch_buf.items[0..4], .little);
        const actual_crc = std.hash.Crc32.hash(scratch_buf.items[4..header_size]);
        if (expected_crc != actual_crc) return error.BadPassword;
        return true;
    }

    const first_byte = reader.takeByte() catch |err| switch (err) {
        error.EndOfStream => return false,
        else => |e| return e,
    };

    var prefix: [min_block_size]u8 = undefined;
    prefix[0] = first_byte;
    reader.readSliceAll(prefix[1..]) catch |err| switch (err) {
        error.EndOfStream => return error.UnexpectedEndOfArchive,
        else => |e| return e,
    };

    const size_vint = bit_reader.decodeVint(prefix[4..min_block_size]) catch return error.MalformedHeader;
    if (size_vint.value == 0 or size_vint.len > 3) return error.MalformedHeader;
    if (size_vint.value > max_header_size) return error.HeaderTooLarge;

    const block_body_size: usize = @intCast(size_vint.value);
    const header_size: usize = 4 + size_vint.len + block_body_size;
    if (header_size < min_block_size) return error.MalformedHeader;
    if (header_size > max_header_size) return error.HeaderTooLarge;

    try scratch_buf.resize(allocator, header_size);
    @memcpy(scratch_buf.items[0..min_block_size], &prefix);
    if (header_size > min_block_size) {
        reader.readSliceAll(scratch_buf.items[min_block_size..header_size]) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };
    }

    const expected_crc = std.mem.readInt(u32, scratch_buf.items[0..4], .little);
    const actual_crc = std.hash.Crc32.hash(scratch_buf.items[4..header_size]);
    if (expected_crc != actual_crc) return error.BadHeaderCrc;
    return true;
}

/// Parses a verified RAR 5.0 header buffer (`raw_header[0..HeaderSize]`).
/// Returned slices borrow directly from `raw_header`.
pub fn parseBlock50(raw_header: []const u8) HeaderError!ParsedBlock {
    if (raw_header.len < min_block_size) return error.MalformedHeader;

    var r = bit_reader.RawReader.init(raw_header);
    const head_crc = try r.get4();
    if (r.crc50() != head_crc) return error.BadHeaderCrc;

    const block_body_size = try r.getV();
    if (block_body_size == 0 or r.remaining() != block_body_size) return error.MalformedHeader;

    const header_type = HeaderType.fromInt(try r.getV());
    const flags = try r.getV();

    var extra_size: usize = 0;
    if ((flags & hfl_extra) != 0) {
        const raw_extra = try r.getV();
        if (raw_extra >= raw_header.len or raw_extra > r.remaining()) return error.MalformedHeader;
        extra_size = @intCast(raw_extra);
    }

    var data_size: u64 = 0;
    if ((flags & hfl_data) != 0) {
        data_size = try r.getV();
    }

    const base = BaseBlock{
        .head_crc = head_crc,
        .header_type = header_type,
        .flags = flags,
        .header_size = raw_header.len,
        .extra_size = extra_size,
        .data_size = data_size,
    };

    const extra_start = raw_header.len - extra_size;
    if (extra_start < r.pos) return error.MalformedHeader;

    switch (header_type) {
        .crypt => {
            const crypt_ver = try r.getV();
            if (crypt_ver > crypto.crypt5_version) return error.UnsupportedCryptVersion;
            const enc_flags = try r.getV();
            const lg2_count = try r.get1();
            if (lg2_count > crypto.crypt5_kdf_lg2_max) return error.KdfIterationsTooHigh;

            var ch = CryptHeader{
                .lg2_count = lg2_count,
                .salt = undefined,
                .use_psw_check = (enc_flags & chfl_pswcheck) != 0,
            };
            try r.copyBytes(&ch.salt);
            if (ch.use_psw_check) {
                try r.copyBytes(&ch.psw_check);
                var csum: [crypto.psw_check_csum_len]u8 = undefined;
                try r.copyBytes(&csum);
                ch.use_psw_check = crypto.verifyPswCheckCsum(&ch.psw_check, &csum);
            }
            return .{ .base = base, .payload = .{ .crypt = ch } };
        },
        .main => {
            const arc_flags = try r.getV();
            var mh = MainHeader{
                .is_volume = (arc_flags & mhfl_volume) != 0,
                .is_solid = (arc_flags & mhfl_solid) != 0,
                .is_protected = (arc_flags & mhfl_protect) != 0,
                .is_locked = (arc_flags & mhfl_lock) != 0,
            };
            if ((arc_flags & mhfl_volnumber) != 0) {
                mh.vol_number = try r.getV();
            }
            if (extra_size > 0) {
                parseMainExtra(raw_header[extra_start..], &mh);
            }
            return .{ .base = base, .payload = .{ .main = mh } };
        },
        .file, .service => {
            const is_service = (header_type == .service);
            const file_flags = try r.getV();
            const unp_size = try r.getV();
            const file_attr = try r.getV();

            var mtime_ns: ?i96 = null;
            if ((file_flags & fhfl_utime) != 0) {
                const unix_sec = try r.get4();
                mtime_ns = @as(i96, unix_sec) * 1_000_000_000;
            }

            var crc32_opt: ?u32 = null;
            if ((file_flags & fhfl_crc32) != 0) {
                crc32_opt = try r.get4();
            }

            const comp_info = try r.getV();
            const method: u3 = @truncate((comp_info >> 7) & 7);
            const raw_ver = comp_info & 0x3f;
            var unp_ver: u16 = switch (raw_ver) {
                0 => 50,
                1 => 70,
                else => 9999,
            };

            const host_os = HostOs.fromRar5(try r.getV());
            const name_size = try r.getV();
            if (name_size > max_path_size or name_size > (extra_start - r.pos)) {
                return error.PathTooLong;
            }
            const name = try r.getBytes(@intCast(name_size));

            const is_dir = (file_flags & fhfl_directory) != 0;
            var win_size: u64 = 0;
            if (!is_dir and raw_ver <= 1) {
                const mask: u64 = if (raw_ver == 0) 0x0f else 0x1f;
                const dict_shift: u6 = @intCast((comp_info >> 10) & mask);
                win_size = @as(u64, 0x20000) << dict_shift;
                if (raw_ver == 1) {
                    const fract = (comp_info >> 15) & 0x1f;
                    win_size += (win_size / 32) * fract;
                    if ((comp_info & fci_rar5_compat) != 0) {
                        unp_ver = 50;
                    }
                    if (win_size > unpack_max_dict) {
                        unp_ver = 9999;
                    }
                }
            }

            var fh = FileHeader{
                .is_service = is_service,
                .name = name,
                .pack_size = data_size,
                .unp_size = unp_size,
                .unp_size_unknown = (file_flags & fhfl_unp_unknown) != 0,
                .is_dir = is_dir,
                .is_solid = (!is_service) and ((comp_info & fci_solid) != 0),
                .split_before = (flags & hfl_split_before) != 0,
                .split_after = (flags & hfl_split_after) != 0,
                .inherited = (flags & hfl_inherited) != 0,
                .sub_block = (flags & hfl_child) != 0,
                .file_attr = file_attr,
                .host_os = host_os,
                .method = method,
                .unp_ver = unp_ver,
                .win_size = win_size,
                .crc32 = crc32_opt,
                .mtime_ns = mtime_ns,
            };

            if (extra_size > 0) {
                try parseFileExtra(raw_header[extra_start..], &fh);
            }

            if (is_service) {
                return .{ .base = base, .payload = .{ .service = fh } };
            }
            return .{ .base = base, .payload = .{ .file = fh } };
        },
        .endarc => {
            const arc_flags = try r.getV();
            return .{
                .base = base,
                .payload = .{ .endarc = .{ .next_volume = (arc_flags & ehfl_next_volume) != 0 } },
            };
        },
        .unknown => {
            return .{ .base = base, .payload = .{ .unknown = {} } };
        },
    }
}

fn parseMainExtra(extra_bytes: []const u8, mh: *MainHeader) void {
    var r = bit_reader.RawReader.init(extra_bytes);
    while (r.remaining() >= 2) {
        const field_size_u64 = r.getV() catch break;
        if (field_size_u64 == 0 or field_size_u64 > r.remaining()) break;
        const field_size: usize = @intCast(field_size_u64);
        const next_pos = r.pos + field_size;

        const field_type = r.getV() catch break;
        if (r.pos > next_pos) break;

        switch (field_type) {
            mhextra_locator => {
                const lflags = r.getV() catch break;
                if ((lflags & mhextra_locator_qlist) != 0) {
                    const off = r.getV() catch break;
                    if (off != 0) mh.qopen_offset = off;
                }
                if ((lflags & mhextra_locator_rr) != 0) {
                    const off = r.getV() catch break;
                    if (off != 0) mh.rr_offset = off;
                }
            },
            mhextra_metadata => {
                const mflags = r.getV() catch break;
                if ((mflags & mhextra_metadata_name) != 0) {
                    const nlen = r.getV() catch break;
                    if (nlen > 0 and nlen < max_path_size and nlen <= (next_pos - r.pos)) {
                        const s = r.getBytes(@intCast(nlen)) catch break;
                        if (s[0] != 0) mh.orig_name = s;
                    }
                }
                if ((mflags & mhextra_metadata_ctime) != 0) {
                    if ((mflags & mhextra_metadata_unixtime) != 0) {
                        if ((mflags & mhextra_metadata_unix_ns) != 0) {
                            const ns = r.get8() catch break;
                            mh.orig_ctime_ns = @intCast(ns);
                        } else {
                            const sec = r.get4() catch break;
                            mh.orig_ctime_ns = @as(i96, sec) * 1_000_000_000;
                        }
                    } else {
                        const win = r.get8() catch break;
                        mh.orig_ctime_ns = winFiletimeToUnixNs(win);
                    }
                }
            },
            else => {},
        }
        r.pos = next_pos;
    }
}

fn parseFileExtra(extra_bytes: []const u8, fh: *FileHeader) HeaderError!void {
    var r = bit_reader.RawReader.init(extra_bytes);
    while (r.remaining() >= 2) {
        const field_size_u64 = r.getV() catch break;
        if (field_size_u64 == 0 or field_size_u64 > r.remaining()) break;
        const field_size: usize = @intCast(field_size_u64);
        var next_pos = r.pos + field_size;

        const field_type = r.getV() catch break;
        if (r.pos > next_pos) break;
        var payload_len = next_pos - r.pos;

        switch (field_type) {
            fhextra_crypt => {
                const enc_ver = try r.getV();
                if (enc_ver > crypto.crypt5_version) return error.UnsupportedCryptVersion;
                const cflags = try r.getV();
                const lg2_count = try r.get1();
                if (lg2_count > crypto.crypt5_kdf_lg2_max) return error.KdfIterationsTooHigh;

                var ci = FileCryptInfo{
                    .lg2_count = lg2_count,
                    .salt = undefined,
                    .iv = undefined,
                    .use_psw_check = (cflags & fhextra_crypt_pswcheck) != 0,
                    .use_hash_mac = (cflags & fhextra_crypt_hashmac) != 0,
                };
                try r.copyBytes(&ci.salt);
                try r.copyBytes(&ci.iv);
                if (ci.use_psw_check) {
                    try r.copyBytes(&ci.psw_check);
                    var csum: [crypto.psw_check_csum_len]u8 = undefined;
                    try r.copyBytes(&csum);
                    ci.use_psw_check = crypto.verifyPswCheckCsum(&ci.psw_check, &csum);
                    // RAR <= 5.21 set service record PswCheck to all zeroes even when flag was set
                    const zero_check: [crypto.psw_check_len]u8 = @splat(0);
                    if (fh.is_service and std.mem.eql(u8, &ci.psw_check, &zero_check)) {
                        ci.use_psw_check = false;
                    }
                }
                fh.crypt = ci;
            },
            fhextra_hash => {
                const htype = r.getV() catch break;
                if (htype == fhextra_hash_blake2 and (next_pos - r.pos) >= blake2sp.digest_length) {
                    var digest: [blake2sp.digest_length]u8 = undefined;
                    r.copyBytes(&digest) catch break;
                    fh.blake2sp = digest;
                }
            },
            fhextra_htime => {
                if (payload_len >= 5) {
                    const tflags = r.getV() catch break;
                    const is_unix = (tflags & fhextra_htime_unixtime) != 0;
                    if ((tflags & fhextra_htime_mtime) != 0) {
                        fh.mtime_ns = if (is_unix)
                            @as(i96, r.get4() catch break) * 1_000_000_000
                        else
                            winFiletimeToUnixNs(r.get8() catch break);
                    }
                    if ((tflags & fhextra_htime_ctime) != 0) {
                        fh.ctime_ns = if (is_unix)
                            @as(i96, r.get4() catch break) * 1_000_000_000
                        else
                            winFiletimeToUnixNs(r.get8() catch break);
                    }
                    if ((tflags & fhextra_htime_atime) != 0) {
                        fh.atime_ns = if (is_unix)
                            @as(i96, r.get4() catch break) * 1_000_000_000
                        else
                            winFiletimeToUnixNs(r.get8() catch break);
                    }
                    if (is_unix and (tflags & fhextra_htime_unix_ns) != 0) {
                        if ((tflags & fhextra_htime_mtime) != 0) {
                            const ns = (r.get4() catch break) & 0x3fff_ffff;
                            if (ns < 1_000_000_000 and fh.mtime_ns != null) fh.mtime_ns.? += ns;
                        }
                        if ((tflags & fhextra_htime_ctime) != 0) {
                            const ns = (r.get4() catch break) & 0x3fff_ffff;
                            if (ns < 1_000_000_000 and fh.ctime_ns != null) fh.ctime_ns.? += ns;
                        }
                        if ((tflags & fhextra_htime_atime) != 0) {
                            const ns = (r.get4() catch break) & 0x3fff_ffff;
                            if (ns < 1_000_000_000 and fh.atime_ns != null) fh.atime_ns.? += ns;
                        }
                    }
                }
            },
            fhextra_version => {
                if (payload_len >= 1) {
                    _ = r.getV() catch break;
                    const ver = r.getV() catch break;
                    if (ver != 0) fh.version_num = ver;
                }
            },
            fhextra_redir => {
                const rtype = RedirType.fromInt(r.getV() catch break);
                const rflags = r.getV() catch break;
                const nsize = r.getV() catch break;
                if (nsize > 0 and nsize < max_path_size and nsize <= (next_pos - r.pos)) {
                    fh.redir_type = rtype;
                    fh.redir_dir_target = (rflags & fhextra_redir_dir) != 0;
                    fh.redir_target = r.getBytes(@intCast(nsize)) catch break;
                }
            },
            fhextra_uowner => {
                const uflags = r.getV() catch break;
                if ((uflags & fhextra_uowner_uname) != 0) {
                    const len = r.getV() catch break;
                    if (len <= (next_pos - r.pos)) {
                        fh.unix_uname = r.getBytes(@intCast(len)) catch break;
                    }
                }
                if ((uflags & fhextra_uowner_gname) != 0) {
                    const len = r.getV() catch break;
                    if (len <= (next_pos - r.pos)) {
                        fh.unix_gname = r.getBytes(@intCast(len)) catch break;
                    }
                }
                if ((uflags & fhextra_uowner_numuid) != 0) {
                    fh.unix_uid = r.getV() catch break;
                }
                if ((uflags & fhextra_uowner_numgid) != 0) {
                    fh.unix_gid = r.getV() catch break;
                }
            },
            fhextra_subdata => {
                // RAR <= 5.21 wrote FHEXTRA_SUBDATA size off by -1 at end of extra area (`arcread.cpp:1266`)
                if (fh.is_service and (extra_bytes.len - next_pos) == 1) {
                    payload_len += 1;
                    next_pos += 1;
                }
                if (payload_len <= r.remaining()) {
                    fh.sub_data = r.getBytes(payload_len) catch break;
                }
            },
            else => {},
        }
        r.pos = next_pos;
    }
}

test "parseBlock50 RAR7 fractional dictionary size calculation" {
    // Build a minimal HEAD_FILE with UnpVer=1 (RAR7), dict_bits=4 (2 MiB base), fract=16 (+1 MiB = 3 MiB)
    // comp_info = 1 (RAR7) | (1 << 7) (method 1) | (4 << 10) | (16 << 15) = 0x081081
    var body = [_]u8{
        0x00, //HeadCRC[0..4] placeholder
        0x00,
        0x00,
        0x00,
        13, // BlockSize = 13 bytes
        0x02, // HEAD_FILE
        0x02, // HFL_DATA
        0x05, // DataSize = 5
        0x00, // FileFlags = 0
        0x0a, // UnpSize = 10
        0x20, // FileAttr
        0x81, // comp_info = 0x81081 -> vint: (0x01|0x80)=0x81, (0x21|0x80)=0xa1, 0x20
        0xa1,
        0x20,
        0x01, // HostOS = Unix
        0x02, // NameSize = 2
        'a',
        'b',
    };
    const crc = std.hash.Crc32.hash(body[4..]);
    std.mem.writeInt(u32, body[0..4], crc, .little);

    const parsed = try parseBlock50(&body);
    try testing.expectEqual(HeaderType.file, parsed.base.header_type);
    const fh = parsed.payload.file;
    try testing.expectEqualStrings("ab", fh.name);
    try testing.expectEqual(@as(u16, 70), fh.unp_ver);
    try testing.expectEqual(@as(u3, 1), fh.method);
    try testing.expectEqual(@as(u64, 3 * 1024 * 1024), fh.win_size);
}
