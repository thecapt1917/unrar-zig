//! High-level RAR archive reader, SFX prefix scanner, entry iterator,
//! RAR 5.0/7.0 store & LZ+filter extractor, solid-stream state manager,
//! and multi-volume spanning reader (`archive.cpp`, `extract.cpp`, `rdwrfn.cpp`).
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
const crypto = @import("crypto.zig");
const blake2sp = @import("blake2sp.zig");
const rar5 = @import("rar5_headers.zig");
const rar3 = @import("rar3_headers.zig");
const unpack50 = @import("unpack50.zig");
const unpack30 = @import("unpack30.zig");
const unpack20 = @import("unpack20.zig");
const volume = @import("volume.zig");
const extract = @import("extract.zig");

pub const max_comment_size: usize = 0x40000; // 256 KiB (`MAXCMTSIZE`)

pub const Format = enum {
    rar50,
    rar30,
};

pub const OpenOptions = struct {
    password: ?[]const u8 = null,
    /// Maximum allowed sliding dictionary allocation (default 512 MiB DoS guard; RAR7 allows up to 64 GiB).
    max_dict_size: u64 = 512 * 1024 * 1024,
    /// Maximum prefix bytes scanned when searching for an embedded SFX `Rar!` signature.
    max_sfx_scan: usize = 2 * 1024 * 1024,
    /// Optional multi-volume provider (auto-populated for filesystem archives opened via `openPath`).
    volume_provider: ?volume.VolumeProvider = null,
    /// Worker thread count for RAR5 parallel Huffman block decoding (`1` = single-threaded, clamped `1..8`).
    threads: u32 = 1,
};

pub const Entry = struct {
    /// Entry path inside archive (UTF-8). Valid until the next `Archive.next()` or `Archive.deinit()`.
    name: []const u8,
    pack_size: u64,
    unp_size: u64,
    unp_size_unknown: bool,
    is_dir: bool,
    is_solid: bool,
    is_encrypted: bool,
    split_before: bool,
    split_after: bool,
    method: u3,
    unp_ver: u16,
    win_size: u64,
    host_os: rar5.HostOs,
    file_attr: u64,
    crc32: ?u32,
    blake2sp: ?[blake2sp.digest_length]u8,
    mtime_ns: ?i96,
    ctime_ns: ?i96,
    atime_ns: ?i96,
    redir_type: rar5.RedirType,
    redir_dir_target: bool,
    redir_target: ?[]const u8,
};

pub const ArchiveError = error{
    NotRarArchive,
    UnsupportedFutureFormat,
    UnsupportedArchiveFormat,
    UnsupportedCompressionMethod,
    SplitEntryRequiresVolumeProvider,
    MissingNextVolume,
    VolumeEncryptionMismatch,
    BadDataCrc,
    BadDataHash,
    CorruptEncryptedStream,
} || rar5.HeaderError || unpack50.UnpackError || Io.Writer.Error || Io.File.OpenError;

const OwnedFile = struct {
    io: Io,
    file: Io.File,
    fs_provider: volume.FsVolumeProvider,
    buf: [16 * 1024]u8 = undefined,
    file_reader: Io.File.Reader = undefined,
};

pub const Archive = struct {
    allocator: Allocator,
    reader: *Io.Reader,
    owned_file: ?*OwnedFile = null,
    active_vol_handle: ?volume.VolumeHandle = null,
    current_vol_name: []u8 = &.{},
    volume_index: usize = 0,
    opts: OpenOptions,

    format: Format,
    sfx_offset: usize,
    headers_encrypted: bool = false,
    header_key: ?[32]u8 = null,
    rar3_new_numbering: bool = true,
    main_info: rar5.MainHeader = .{},
    next_volume: bool = false,
    reached_end: bool = false,

    header_buf: std.ArrayList(u8) = .empty,
    kdf5_cache: crypto.Kdf5Cache = .{},
    unpacker50: unpack50.Unpack50,
    unpacker30: unpack30.Unpack30,
    unpacker20: unpack20.Unpack20,
    comment_buf: ?[]u8 = null,
    current_file5: ?rar5.FileHeader = null,
    current_file3: ?rar3.FileHeader3 = null,
    pending_data_bytes: u64 = 0,

    /// Opens an archive from any `*std.Io.Reader` (memory buffer, file reader, or stream).
    pub fn openReader(allocator: Allocator, reader: *Io.Reader, opts: OpenOptions) ArchiveError!Archive {
        const sig = try scanSignature(reader, opts.max_sfx_scan);

        var self = Archive{
            .allocator = allocator,
            .reader = reader,
            .opts = opts,
            .format = sig.format,
            .sfx_offset = sig.offset,
            .unpacker50 = unpack50.Unpack50.init(allocator),
            .unpacker30 = unpack30.Unpack30.init(allocator),
            .unpacker20 = unpack20.Unpack20.init(allocator),
        };
        self.unpacker50.threads = std.math.clamp(opts.threads, 1, 8);
        errdefer self.deinit();

        switch (sig.format) {
            .rar50 => try self.readInitialHeaders50(),
            .rar30 => try self.readInitialHeaders30(),
        }

        return self;
    }

    /// Opens an archive directly from a filesystem path (`std.Io.Dir.cwd()`),
    /// automatically enabling `.partN.rar` / `.r00` multi-volume resolution unless overridden.
    pub fn openPath(allocator: Allocator, io: Io, sub_path: []const u8, opts: OpenOptions) ArchiveError!Archive {
        const file = try Io.Dir.cwd().openFile(io, sub_path, .{});
        errdefer file.close(io);

        const owned = try allocator.create(OwnedFile);
        errdefer allocator.destroy(owned);

        owned.* = .{
            .io = io,
            .file = file,
            .fs_provider = .{ .io = io },
        };
        owned.file_reader = file.reader(io, &owned.buf);

        var effective_opts = opts;
        if (effective_opts.volume_provider == null) {
            effective_opts.volume_provider = owned.fs_provider.provider();
        }

        var arc = try openReader(allocator, &owned.file_reader.interface, effective_opts);
        errdefer arc.deinit();
        arc.owned_file = owned;
        arc.current_vol_name = try allocator.dupe(u8, sub_path);
        return arc;
    }

    fn clearCurrentFile3(self: *Archive) void {
        if (self.current_file3) |fh3| {
            self.allocator.free(fh3.name);
            self.current_file3 = null;
        }
    }

    pub fn deinit(self: *Archive) void {
        self.clearCurrentFile3();
        if (self.header_key) |*hk| {
            std.crypto.secureZero(u8, hk);
        }
        self.kdf5_cache.deinit();
        self.unpacker50.deinit();
        self.unpacker30.deinit();
        self.unpacker20.deinit();
        if (self.comment_buf) |cb| {
            self.allocator.free(cb);
            self.comment_buf = null;
        }
        self.header_buf.deinit(self.allocator);
        if (self.current_vol_name.len > 0) {
            self.allocator.free(self.current_vol_name);
            self.current_vol_name = &.{};
        }
        if (self.active_vol_handle) |*vh| {
            vh.close();
            self.active_vol_handle = null;
        }
        if (self.owned_file) |owned| {
            owned.file.close(owned.io);
            self.allocator.destroy(owned);
            self.owned_file = null;
        }
    }

    /// High-level helper extracting all (or filtered) entries safely into `dest_dir`.
    pub fn extractToDir(self: *Archive, io: Io, dest_dir: Io.Dir, opts: extract.ExtractDirOptions) !extract.ExtractStats {
        return extract.extractArchiveToDir(self, io, dest_dir, opts);
    }

    /// Returns the archive comment (UTF-8) if already encountered during iteration, or `null`.
    pub fn comment(self: *const Archive) ?[]const u8 {
        return self.comment_buf;
    }

    /// Scans the archive until the archive comment (`CMT` service block) is found or EOF is reached.
    /// Returns the UTF-8 comment slice (owned by `Archive`) or `null` if the archive has no comment.
    pub fn readComment(self: *Archive) ArchiveError!?[]const u8 {
        if (self.comment_buf) |cb| return cb;
        while (try self.next()) |_| {
            if (self.comment_buf) |cb| return cb;
        }
        return self.comment_buf;
    }

    fn storeCommentRaw(self: *Archive, raw: []const u8, is_utf16le: bool) ArchiveError!void {
        if (self.comment_buf) |old| {
            self.allocator.free(old);
            self.comment_buf = null;
        }

        const decoded: []u8 = if (is_utf16le and raw.len >= 2) blk: {
            const count = raw.len / 2;
            const units = try self.allocator.alloc(u16, count);
            defer self.allocator.free(units);
            var idx: usize = 0;
            while (idx < count) : (idx += 1) {
                units[idx] = std.mem.readInt(u16, raw[idx * 2 ..][0..2], .little);
            }
            break :blk std.unicode.utf16LeToUtf8Alloc(self.allocator, units) catch
                try self.allocator.dupe(u8, raw);
        } else try self.allocator.dupe(u8, raw);

        if (std.mem.findScalar(u8, decoded, 0x1a)) |eof_pos| {
            const trimmed = try self.allocator.dupe(u8, decoded[0..eof_pos]);
            self.allocator.free(decoded);
            self.comment_buf = trimmed;
        } else {
            self.comment_buf = decoded;
        }
    }

    /// Advances to and returns the next file/directory/link entry, or `null` at end of archive.
    /// Automatically skips any unread payload bytes from the previous entry (maintaining solid state).
    pub fn next(self: *Archive) ArchiveError!?Entry {
        if (self.pending_data_bytes > 0) {
            try self.skipCurrent();
        }
        self.current_file5 = null;
        self.clearCurrentFile3();
        if (self.reached_end) return null;

        switch (self.format) {
            .rar50 => return self.next50(),
            .rar30 => return self.next30(),
        }
    }

    /// Skips the current entry's packed data payload.
    /// For solid compressed entries, transparently decompresses into a discard sink so the
    /// sliding dictionary and Huffman tables remain valid for subsequent entries.
    pub fn skipCurrent(self: *Archive) ArchiveError!void {
        if (self.current_file5) |fh| {
            if ((self.main_info.is_solid or fh.is_solid) and
                !fh.is_dir and
                fh.method != 0 and
                self.pending_data_bytes > 0)
            {
                var discard_buf: [1024]u8 = undefined;
                var dw = Io.Writer.Discarding.init(&discard_buf);
                try self.extractCurrentInternal(fh, &dw.writer, false);
                return;
            }
            if (fh.split_after) {
                var discard_buf: [1024]u8 = undefined;
                var dw = Io.Writer.Discarding.init(&discard_buf);
                try self.extractCurrentInternal(fh, &dw.writer, false);
                return;
            }
        }
        if (self.current_file3) |fh3| {
            if (((self.main_info.is_solid or fh3.is_solid) and !fh3.is_dir and fh3.method != 0 and self.pending_data_bytes > 0) or
                fh3.split_after)
            {
                var discard_buf: [1024]u8 = undefined;
                var dw = Io.Writer.Discarding.init(&discard_buf);
                try self.extractCurrentInternal30(fh3, &dw.writer, false);
                return;
            }
        }
        if (self.pending_data_bytes == 0) return;

        self.reader.discardAll64(self.pending_data_bytes) catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEndOfArchive,
            else => |e| return e,
        };
        self.pending_data_bytes = 0;
    }

    /// Extracts the current entry's unpacked payload into `writer` and verifies
    /// its CRC32 and/or BLAKE2sp checksum (including RAR5 password-MAC'd hashes).
    pub fn extractCurrent(self: *Archive, writer: *Io.Writer) ArchiveError!void {
        if (self.current_file5) |fh| {
            try self.extractCurrentInternal(fh, writer, true);
            try writer.flush();
            return;
        }
        if (self.current_file3) |fh3| {
            try self.extractCurrentInternal30(fh3, writer, true);
            try writer.flush();
            return;
        }
        return error.MalformedHeader;
    }

    fn extractCurrentInternal(
        self: *Archive,
        fh: rar5.FileHeader,
        writer: *Io.Writer,
        verify_checksum: bool,
    ) ArchiveError!void {
        if (fh.split_before) {
            return error.SplitEntryRequiresVolumeProvider;
        }
        if (fh.win_size > self.opts.max_dict_size) {
            return error.DictionaryTooLarge;
        }

        if (fh.is_dir or (fh.redir_type != .none and fh.pack_size == 0 and !fh.split_after)) {
            if (self.pending_data_bytes > 0) {
                self.reader.discardAll64(self.pending_data_bytes) catch |err| switch (err) {
                    error.EndOfStream => return error.UnexpectedEndOfArchive,
                    else => |e| return e,
                };
                self.pending_data_bytes = 0;
            }
            return;
        }

        var decryptor: ?StreamDecryptor = null;
        var hash_key_for_mac: ?[32]u8 = null;
        defer if (hash_key_for_mac) |*hk| std.crypto.secureZero(u8, hk);

        if (fh.crypt) |ci| {
            const pwd = self.opts.password orelse return error.MissingPassword;
            var derived = try self.kdf5_cache.derive(pwd, &ci.salt, ci.lg2_count);
            defer derived.wipe();

            if (ci.use_psw_check and
                !std.crypto.timing_safe.eql([crypto.psw_check_len]u8, derived.psw_check, ci.psw_check))
            {
                return error.BadPassword;
            }
            if (ci.use_hash_mac) {
                hash_key_for_mac = derived.hash_key;
            }
            if (!fh.split_after and ((fh.pack_size & crypto.block_mask) != 0 or (fh.method == 0 and fh.pack_size < fh.unp_size))) {
                return error.CorruptEncryptedStream;
            }
            decryptor = .{ .aes_cbc = crypto.AesCbcDecryptor.initAes256(derived.key, ci.iv) };
        }

        var packed_stream = PackedDataStream{
            .arc = self,
            .pack_left = self.pending_data_bytes,
            .split_after = fh.split_after,
            .decryptor = decryptor,
            .final_crc32 = fh.crc32,
            .final_blake2 = fh.blake2sp,
        };

        var out_sink = HashingSink{
            .writer = writer,
            .crc_hasher = std.hash.Crc32.init(),
            .b2_hasher = blake2sp.Blake2sp.init(),
            .track_crc = verify_checksum,
            .track_b2 = verify_checksum,
        };

        if (fh.method == 0) {
            if (fh.crypt == null and !fh.split_after and !fh.unp_size_unknown and fh.pack_size != fh.unp_size) {
                return error.MalformedHeader;
            }
            var unp_left: u64 = fh.unp_size;
            var buf: [4096]u8 = undefined;
            while (true) {
                const got = try packed_stream.read(&buf);
                if (got == 0) break;
                const to_write: usize = if (fh.unp_size_unknown)
                    got
                else
                    @intCast(@min(@as(u64, got), unp_left));
                if (to_write > 0) {
                    try out_sink.write(buf[0..to_write]);
                    if (!fh.unp_size_unknown) unp_left -= to_write;
                }
            }
        } else if (fh.method <= 5 and (fh.unp_ver == 50 or fh.unp_ver == 70)) {
            try self.unpacker50.decompress(
                packed_stream.source(),
                out_sink.sink(),
                fh.win_size,
                self.opts.max_dict_size,
                fh.unp_size,
                fh.unp_size_unknown,
                fh.unp_ver,
                fh.is_solid,
            );
            try packed_stream.drainRemaining();
        } else {
            return error.UnsupportedCompressionMethod;
        }

        self.pending_data_bytes = 0;

        if (!verify_checksum) return;

        if (packed_stream.final_crc32) |expected_crc| {
            var computed_crc = out_sink.crc_hasher.final();
            if (hash_key_for_mac) |hk| {
                computed_crc = crypto.convertCrc32ToMac(computed_crc, &hk);
            }
            if (computed_crc != expected_crc) return error.BadDataCrc;
        }

        if (packed_stream.final_blake2) |expected_b2| {
            var computed_b2: [blake2sp.digest_length]u8 = undefined;
            out_sink.b2_hasher.final(&computed_b2);
            if (hash_key_for_mac) |hk| {
                computed_b2 = crypto.convertBlake2ToMac(&computed_b2, &hk);
            }
            if (!std.mem.eql(u8, &computed_b2, &expected_b2)) return error.BadDataHash;
        }
    }

    fn readInitialHeaders50(self: *Archive) ArchiveError!void {
        var saw_main = false;
        while (!saw_main) {
            const has_block = try rar5.readRawBlock50(
                self.allocator,
                self.reader,
                &self.header_buf,
                self.header_key,
            );
            if (!has_block) return error.UnexpectedEndOfArchive;

            const parsed = try rar5.parseBlock50(self.header_buf.items);
            if (parsed.base.data_size > 0) {
                self.reader.discardAll64(parsed.base.data_size) catch |err| switch (err) {
                    error.EndOfStream => return error.UnexpectedEndOfArchive,
                    else => |e| return e,
                };
            }

            switch (parsed.payload) {
                .crypt => |ch| {
                    if (self.headers_encrypted) return error.MalformedHeader;
                    const pwd = self.opts.password orelse return error.MissingPassword;
                    var derived = try self.kdf5_cache.derive(pwd, &ch.salt, ch.lg2_count);
                    defer derived.wipe();

                    if (ch.use_psw_check and
                        !std.crypto.timing_safe.eql([crypto.psw_check_len]u8, derived.psw_check, ch.psw_check))
                    {
                        return error.BadPassword;
                    }
                    self.headers_encrypted = true;
                    self.header_key = derived.key;
                },
                .main => |mh| {
                    self.main_info = mh;
                    saw_main = true;
                },
                else => return error.MalformedHeader,
            }
        }
    }

    /// Switches `self.reader` to the next volume, validating signature, encryption consistency,
    /// and `HEAD_MAIN`. Returns `false` if no next volume exists.
    fn openNextVolume(self: *Archive) ArchiveError!bool {
        const provider = self.opts.volume_provider orelse return error.SplitEntryRequiresVolumeProvider;
        const next_idx = self.volume_index + 1;
        const old_numbering = (self.format == .rar30 and !self.rar3_new_numbering);
        const handle_opt = provider.openNext(
            self.allocator,
            self.current_vol_name,
            next_idx,
            old_numbering,
        ) catch return error.MissingNextVolume;

        var handle = handle_opt orelse return false;
        errdefer handle.close();

        if (self.active_vol_handle) |*old_vh| {
            old_vh.close();
        }
        self.active_vol_handle = handle;
        self.reader = handle.reader;
        self.volume_index = next_idx;
        if (handle.name.len > 0) {
            if (self.current_vol_name.len > 0) self.allocator.free(self.current_vol_name);
            self.current_vol_name = try self.allocator.dupe(u8, handle.name);
        }

        const sig = try scanSignature(self.reader, self.opts.max_sfx_scan);
        if (sig.format != self.format) return error.MalformedHeader;

        const prev_encrypted = self.headers_encrypted;
        self.headers_encrypted = false;
        if (self.header_key) |*hk| std.crypto.secureZero(u8, hk);
        self.header_key = null;

        switch (self.format) {
            .rar50 => try self.readInitialHeaders50(),
            .rar30 => try self.readInitialHeaders30(),
        }
        if (self.headers_encrypted != prev_encrypted) return error.VolumeEncryptionMismatch;
        return true;
    }

    fn readInitialHeaders30(self: *Archive) ArchiveError!void {
        const has_block = try rar3.readRawBlock30(self.allocator, self.reader, &self.header_buf, null);
        if (!has_block) return error.UnexpectedEndOfArchive;
        const parsed = try rar3.parseBlock30(self.allocator, self.header_buf.items);
        switch (parsed.payload) {
            .main => |mh| {
                self.main_info = .{
                    .is_volume = mh.is_volume,
                    .is_solid = mh.is_solid,
                    .is_locked = mh.is_locked,
                    .is_protected = mh.is_protected,
                };
                self.rar3_new_numbering = mh.new_numbering;
                self.headers_encrypted = mh.headers_encrypted;
                if (self.headers_encrypted and self.opts.password == null) {
                    return error.MissingPassword;
                }
            },
            else => return error.MalformedHeader,
        }
    }

    fn next30(self: *Archive) ArchiveError!?Entry {
        while (true) {
            const dec_pwd: ?[]const u8 = if (self.headers_encrypted) self.opts.password else null;
            const has_block = try rar3.readRawBlock30(self.allocator, self.reader, &self.header_buf, dec_pwd);
            if (!has_block) {
                self.reached_end = true;
                return null;
            }
            const parsed = try rar3.parseBlock30(self.allocator, self.header_buf.items);
            switch (parsed.payload) {
                .file => |fh| {
                    self.current_file3 = fh;
                    self.pending_data_bytes = fh.pack_size;
                    return Entry{
                        .name = fh.name,
                        .pack_size = fh.pack_size,
                        .unp_size = fh.unp_size,
                        .unp_size_unknown = fh.unp_size_unknown,
                        .is_dir = fh.is_dir,
                        .is_solid = fh.is_solid,
                        .is_encrypted = fh.is_encrypted,
                        .split_before = fh.split_before,
                        .split_after = fh.split_after,
                        .method = fh.method,
                        .unp_ver = fh.unp_ver,
                        .win_size = fh.win_size,
                        .host_os = fh.host_os,
                        .file_attr = fh.file_attr,
                        .crc32 = fh.crc32,
                        .blake2sp = null,
                        .mtime_ns = fh.mtime_ns,
                        .ctime_ns = fh.ctime_ns,
                        .atime_ns = fh.atime_ns,
                        .redir_type = fh.redir_type,
                        .redir_dir_target = false,
                        .redir_target = null,
                    };
                },
                .service => |sh| {
                    defer self.allocator.free(sh.name);
                    if (std.mem.eql(u8, sh.name, "CMT") and
                        sh.unp_size > 0 and
                        sh.unp_size <= max_comment_size and
                        !sh.split_before and
                        !sh.split_after and
                        (!sh.is_encrypted or self.opts.password != null))
                    {
                        self.pending_data_bytes = parsed.data_size;
                        var aw: Io.Writer.Allocating = .init(self.allocator);
                        defer aw.deinit();
                        try self.extractCurrentInternal30(sh, &aw.writer, true);
                        const is_utf16 = (sh.file_attr & rar3.subhead_flags_cmt_unicode) != 0;
                        try self.storeCommentRaw(aw.writer.buffered(), is_utf16);
                    } else if (parsed.data_size > 0) {
                        self.reader.discardAll64(parsed.data_size) catch |err| switch (err) {
                            error.EndOfStream => return error.UnexpectedEndOfArchive,
                            else => |e| return e,
                        };
                    }
                },
                .endarc => |eh| {
                    self.next_volume = eh.next_volume;
                    if (eh.next_volume and self.opts.volume_provider != null) {
                        const opened = try self.openNextVolume();
                        if (opened) continue;
                    }
                    self.reached_end = true;
                    return null;
                },
                .cmt, .protect, .old_service, .unknown => {
                    if (parsed.data_size > 0) {
                        self.reader.discardAll64(parsed.data_size) catch |err| switch (err) {
                            error.EndOfStream => return error.UnexpectedEndOfArchive,
                            else => |e| return e,
                        };
                    }
                },
                .main => return error.MalformedHeader,
            }
        }
    }

    fn extractCurrentInternal30(
        self: *Archive,
        fh: rar3.FileHeader3,
        writer: *Io.Writer,
        verify_checksum: bool,
    ) ArchiveError!void {
        if (fh.split_before) return error.SplitEntryRequiresVolumeProvider;
        if (fh.win_size > self.opts.max_dict_size) return error.DictionaryTooLarge;

        if (fh.is_dir) {
            if (self.pending_data_bytes > 0) {
                self.reader.discardAll64(self.pending_data_bytes) catch |err| switch (err) {
                    error.EndOfStream => return error.UnexpectedEndOfArchive,
                    else => |e| return e,
                };
                self.pending_data_bytes = 0;
            }
            return;
        }

        var decryptor: ?StreamDecryptor = null;
        if (fh.is_encrypted) {
            const pwd = self.opts.password orelse return error.MissingPassword;
            if (fh.unp_ver == 20 or fh.unp_ver == 26) {
                if (!fh.split_after and ((fh.pack_size & crypto.block_mask) != 0 or (fh.method == 0 and fh.pack_size < fh.unp_size))) {
                    return error.CorruptEncryptedStream;
                }
                decryptor = .{ .rar20 = crypto.Crypt20.init(pwd) };
            } else {
                var derived = if (fh.salt) |s|
                    try crypto.deriveRar3Key(pwd, &s)
                else
                    try crypto.deriveRar3Key(pwd, null);
                defer derived.wipe();
                if (!fh.split_after and ((fh.pack_size & crypto.block_mask) != 0 or (fh.method == 0 and fh.pack_size < fh.unp_size))) {
                    return error.CorruptEncryptedStream;
                }
                decryptor = .{ .aes_cbc = crypto.AesCbcDecryptor.initAes128(derived.key, derived.iv) };
            }
        }

        var packed_stream = PackedDataStream{
            .arc = self,
            .pack_left = self.pending_data_bytes,
            .split_after = fh.split_after,
            .decryptor = decryptor,
            .final_crc32 = fh.crc32,
            .final_blake2 = null,
        };

        var out_sink = HashingSink{
            .writer = writer,
            .crc_hasher = std.hash.Crc32.init(),
            .b2_hasher = blake2sp.Blake2sp.init(),
            .track_crc = verify_checksum,
            .track_b2 = false,
        };

        if (fh.method == 0) {
            var unp_left: u64 = fh.unp_size;
            var buf: [4096]u8 = undefined;
            while (true) {
                const got = try packed_stream.read(&buf);
                if (got == 0) break;
                const to_write: usize = if (fh.unp_size_unknown)
                    got
                else
                    @intCast(@min(@as(u64, got), unp_left));
                if (to_write > 0) {
                    try out_sink.write(buf[0..to_write]);
                    if (!fh.unp_size_unknown) unp_left -= to_write;
                }
            }
        } else if (fh.method <= 5 and (fh.unp_ver == 29 or fh.unp_ver == 36)) {
            try self.unpacker30.decompress(
                packed_stream.source(),
                out_sink.sink(),
                fh.win_size,
                self.opts.max_dict_size,
                fh.unp_size,
                fh.unp_size_unknown,
                fh.is_solid,
            );
            try packed_stream.drainRemaining();
        } else if (fh.method <= 5 and (fh.unp_ver == 20 or fh.unp_ver == 26)) {
            try self.unpacker20.decompress(
                packed_stream.source(),
                out_sink.sink(),
                fh.win_size,
                self.opts.max_dict_size,
                fh.unp_size,
                fh.is_solid,
            );
            try packed_stream.drainRemaining();
        } else {
            return error.UnsupportedCompressionMethod;
        }

        self.pending_data_bytes = 0;

        if (verify_checksum) {
            if (packed_stream.final_crc32) |expected_crc| {
                if (out_sink.crc_hasher.final() != expected_crc) return error.BadDataCrc;
            }
        }
    }

    fn next50(self: *Archive) ArchiveError!?Entry {
        while (true) {
            const has_block = try rar5.readRawBlock50(
                self.allocator,
                self.reader,
                &self.header_buf,
                self.header_key,
            );
            if (!has_block) {
                self.reached_end = true;
                return null;
            }

            const parsed = try rar5.parseBlock50(self.header_buf.items);
            switch (parsed.payload) {
                .file => |fh| {
                    self.current_file5 = fh;
                    self.pending_data_bytes = parsed.base.data_size;
                    return Entry{
                        .name = fh.name,
                        .pack_size = fh.pack_size,
                        .unp_size = fh.unp_size,
                        .unp_size_unknown = fh.unp_size_unknown,
                        .is_dir = fh.is_dir,
                        .is_solid = fh.is_solid,
                        .is_encrypted = fh.crypt != null,
                        .split_before = fh.split_before,
                        .split_after = fh.split_after,
                        .method = fh.method,
                        .unp_ver = fh.unp_ver,
                        .win_size = fh.win_size,
                        .host_os = fh.host_os,
                        .file_attr = fh.file_attr,
                        .crc32 = fh.crc32,
                        .blake2sp = fh.blake2sp,
                        .mtime_ns = fh.mtime_ns,
                        .ctime_ns = fh.ctime_ns,
                        .atime_ns = fh.atime_ns,
                        .redir_type = fh.redir_type,
                        .redir_dir_target = fh.redir_dir_target,
                        .redir_target = fh.redir_target,
                    };
                },
                .service => |sh| {
                    if (std.mem.eql(u8, sh.name, "CMT") and
                        sh.unp_size > 0 and
                        sh.unp_size <= max_comment_size and
                        !sh.split_before and
                        !sh.split_after and
                        (sh.crypt == null or self.opts.password != null))
                    {
                        self.pending_data_bytes = parsed.base.data_size;
                        var aw: Io.Writer.Allocating = .init(self.allocator);
                        defer aw.deinit();
                        try self.extractCurrentInternal(sh, &aw.writer, true);
                        try self.storeCommentRaw(aw.writer.buffered(), false);
                    } else if (parsed.base.data_size > 0) {
                        self.reader.discardAll64(parsed.base.data_size) catch |err| switch (err) {
                            error.EndOfStream => return error.UnexpectedEndOfArchive,
                            else => |e| return e,
                        };
                    }
                },
                .endarc => |eh| {
                    self.next_volume = eh.next_volume;
                    if (eh.next_volume and self.opts.volume_provider != null) {
                        const opened = try self.openNextVolume();
                        if (opened) continue;
                    }
                    self.reached_end = true;
                    return null;
                },
                .unknown => {
                    if (!parsed.base.skipIfUnknown()) return error.MalformedHeader;
                    if (parsed.base.data_size > 0) {
                        self.reader.discardAll64(parsed.base.data_size) catch |err| switch (err) {
                            error.EndOfStream => return error.UnexpectedEndOfArchive,
                            else => |e| return e,
                        };
                    }
                },
                .main, .crypt => return error.MalformedHeader,
            }
        }
    }
};

const StreamDecryptor = union(enum) {
    aes_cbc: crypto.AesCbcDecryptor,
    rar20: crypto.Crypt20,

    fn blockMask(self: StreamDecryptor) usize {
        return switch (self) {
            .aes_cbc, .rar20 => crypto.block_mask,
        };
    }

    fn decryptInPlace(self: *StreamDecryptor, data: []u8) crypto.CryptoError!void {
        switch (self.*) {
            .aes_cbc => |*d| try d.decryptInPlace(data),
            .rar20 => |*d| try d.decryptInPlace(data),
        }
    }
};

const PackedDataStream = struct {
    arc: *Archive,
    pack_left: u64,
    split_after: bool,
    decryptor: ?StreamDecryptor,
    final_crc32: ?u32,
    final_blake2: ?[blake2sp.digest_length]u8,

    fn source(self: *PackedDataStream) unpack50.PackedSource {
        return .{ .ctx = self, .readFn = readErased };
    }

    fn readErased(ctx: *anyopaque, dst: []u8) anyerror!usize {
        const self: *PackedDataStream = @ptrCast(@alignCast(ctx));
        return self.read(dst);
    }

    fn read(self: *PackedDataStream, dst: []u8) ArchiveError!usize {
        var max_req = dst.len;
        const align_mask: usize = if (self.decryptor) |d| d.blockMask() else 0;
        if (align_mask != 0) {
            max_req &= ~align_mask;
            if (max_req == 0) return 0;
        }

        var total: usize = 0;
        while (total < max_req) {
            if (self.pack_left == 0) {
                if (!self.split_after) break;
                try self.advanceSplitVolume();
                continue;
            }

            const want: usize = @intCast(@min(@as(u64, max_req - total), self.pack_left));
            self.arc.reader.readSliceAll(dst[total .. total + want]) catch |err| switch (err) {
                error.EndOfStream => return error.UnexpectedEndOfArchive,
                else => |e| return e,
            };
            total += want;
            self.pack_left -= want;
            self.arc.pending_data_bytes = self.pack_left;

            // Stop once we have data unless decryption needs more bytes for 16-byte alignment
            if (align_mask == 0 or (total & align_mask) == 0) {
                break;
            }
        }

        if (total > 0) {
            if (self.decryptor) |*dec| {
                if ((total & align_mask) != 0) return error.CorruptEncryptedStream;
                try dec.decryptInPlace(dst[0..total]);
            }
        }
        return total;
    }

    fn drainRemaining(self: *PackedDataStream) ArchiveError!void {
        while (true) {
            if (self.pack_left > 0) {
                self.arc.reader.discardAll64(self.pack_left) catch |err| switch (err) {
                    error.EndOfStream => return error.UnexpectedEndOfArchive,
                    else => |e| return e,
                };
                self.pack_left = 0;
                self.arc.pending_data_bytes = 0;
            }
            if (!self.split_after) break;
            try self.advanceSplitVolume();
        }
    }

    fn advanceSplitVolume(self: *PackedDataStream) ArchiveError!void {
        const opened = try self.arc.openNextVolume();
        if (!opened) return error.MissingNextVolume;

        // Scan next volume until the continuation HEAD_FILE
        while (true) {
            if (self.arc.format == .rar30) {
                const dec_pwd: ?[]const u8 = if (self.arc.headers_encrypted) self.arc.opts.password else null;
                const has_block = try rar3.readRawBlock30(
                    self.arc.allocator,
                    self.arc.reader,
                    &self.arc.header_buf,
                    dec_pwd,
                );
                if (!has_block) return error.UnexpectedEndOfArchive;
                const parsed = try rar3.parseBlock30(self.arc.allocator, self.arc.header_buf.items);
                switch (parsed.payload) {
                    .file => |next_fh| {
                        defer self.arc.allocator.free(next_fh.name);
                        if (!next_fh.split_before) return error.MalformedHeader;
                        self.pack_left = next_fh.pack_size;
                        self.arc.pending_data_bytes = next_fh.pack_size;
                        self.split_after = next_fh.split_after;
                        if (!next_fh.split_after) self.final_crc32 = next_fh.crc32;
                        return;
                    },
                    .service => |sh| {
                        self.arc.allocator.free(sh.name);
                        if (parsed.data_size > 0) {
                            self.arc.reader.discardAll64(parsed.data_size) catch |err| switch (err) {
                                error.EndOfStream => return error.UnexpectedEndOfArchive,
                                else => |e| return e,
                            };
                        }
                    },
                    .cmt, .protect, .old_service, .unknown => {
                        if (parsed.data_size > 0) {
                            self.arc.reader.discardAll64(parsed.data_size) catch |err| switch (err) {
                                error.EndOfStream => return error.UnexpectedEndOfArchive,
                                else => |e| return e,
                            };
                        }
                    },
                    else => return error.MalformedHeader,
                }
                continue;
            }

            const has_block = try rar5.readRawBlock50(
                self.arc.allocator,
                self.arc.reader,
                &self.arc.header_buf,
                self.arc.header_key,
            );
            if (!has_block) return error.UnexpectedEndOfArchive;
            const parsed = try rar5.parseBlock50(self.arc.header_buf.items);
            switch (parsed.payload) {
                .file => |next_fh| {
                    if (!next_fh.split_before) return error.MalformedHeader;
                    self.pack_left = parsed.base.data_size;
                    self.arc.pending_data_bytes = parsed.base.data_size;
                    self.split_after = next_fh.split_after;
                    if (!next_fh.split_after) {
                        self.final_crc32 = next_fh.crc32;
                        self.final_blake2 = next_fh.blake2sp;
                    }
                    return;
                },
                .service, .unknown => {
                    if (parsed.base.data_size > 0) {
                        self.arc.reader.discardAll64(parsed.base.data_size) catch |err| switch (err) {
                            error.EndOfStream => return error.UnexpectedEndOfArchive,
                            else => |e| return e,
                        };
                    }
                },
                else => return error.MalformedHeader,
            }
        }
    }
};

const HashingSink = struct {
    writer: *Io.Writer,
    crc_hasher: std.hash.Crc32,
    b2_hasher: blake2sp.Blake2sp,
    track_crc: bool,
    track_b2: bool,

    fn sink(self: *HashingSink) unpack50.OutputSink {
        return .{ .ctx = self, .writeFn = writeErased };
    }

    fn writeErased(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *HashingSink = @ptrCast(@alignCast(ctx));
        return self.write(data);
    }

    fn write(self: *HashingSink, data: []const u8) Io.Writer.Error!void {
        if (self.track_crc) self.crc_hasher.update(data);
        if (self.track_b2) self.b2_hasher.update(data);
        try self.writer.writeAll(data);
    }
};

const SigMatch = struct {
    format: Format,
    offset: usize,
};

/// Single-pass streaming scanner for `Rar!\x1a\x07\x01\x00` (RAR5) or `Rar!\x1a\x07\x00` (RAR3)
/// within the first `max_scan` bytes, leaving `reader` positioned immediately after the signature.
fn scanSignature(reader: *Io.Reader, max_scan: usize) ArchiveError!SigMatch {
    const prefix = [6]u8{ 'R', 'a', 'r', '!', 0x1a, 0x07 };
    var matched: usize = 0;
    var total_read: usize = 0;
    const limit = max_scan + rar5.signature.len;

    while (total_read < limit) {
        const b = reader.takeByte() catch |err| switch (err) {
            error.EndOfStream => return error.NotRarArchive,
            else => |e| return e,
        };
        total_read += 1;

        if (matched < 6) {
            if (b == prefix[matched]) {
                matched += 1;
            } else if (b == prefix[0]) {
                matched = 1;
            } else {
                matched = 0;
            }
        } else if (matched == 6) {
            const sig_start = total_read - 7;
            if (sig_start > max_scan) return error.NotRarArchive;

            if (b == 0x00) {
                return .{ .format = .rar30, .offset = sig_start };
            } else if (b == 0x01) {
                matched = 7;
            } else if (b > 1 and b < 5) {
                return error.UnsupportedFutureFormat;
            } else {
                matched = if (b == prefix[0]) 1 else 0;
            }
        } else {
            const sig_start = total_read - 8;
            if (b == 0x00) {
                return .{ .format = .rar50, .offset = sig_start };
            }
            matched = if (b == prefix[0]) 1 else 0;
        }
    }
    return error.NotRarArchive;
}

const fix_plain_hex =
    "526172211a070100c51a3332030100006b9dd581120202000300ed0300f15365" ++
    "000104646f6373d9b537fe4702032a210421a403b5d0bdd500010e646f63732f" ++
    "68656c6c6f2e747874220200cec8f56beaa19d5c3b28effd38d710991c3b1ebc" ++
    "f04f499f107c84cb601c20f00603037bf1536548656c6c6f2066726f6d207075" ++
    "7265205a696720302e31372e3120556e52415221c9ca3eee2602030e000000ff" ++
    "0300010d646f63732f6c696e6b2e7478740d0501000968656c6c6f2e74787419" ++
    "b23a3503050000";

const fix_enc_file_hex =
    "526172211a070100c51a33320301000097f89cbe6d02035420041b80036a3d1b" ++
    "6200010a7365637265742e7478743001000304101112131415161718191a1b1c" ++
    "1d1e1f202122232425262728292a2b2c2d2e2fae6d6ea4051fabd9fa91643722" ++
    "0200f905571490e612162ea678b49834319bdb62faa2925a95829516c7fc660f" ++
    "cf83e7854f6f3f6bff61ea43f26e3a97d75f3cbdaee903c93172de2964fe521a" ++
    "e37b19b23a3503050000";

const fix_hp_hex =
    "526172211a07010093c2d9812104000001043132333435363738393a3b3c3d3e" ++
    "3f40132246880ae762bc6a2e2e29505152535455565758595a5b5c5d5e5f7265" ++
    "d15ad8cc8e5c863d6b5f1ce8bacd606162636465666768696a6b6c6d6e6fede1" ++
    "a48630f85234003337c6c1dcab13842b9d7e45c2878128b80365f8e6c9e553e6" ++
    "ce128fe6771a3486aab1e673248db94a64edc2c5b34c76cb8c0eeecf97bf6ba3" ++
    "524d1356e150a12870f6bcbbe9bf3f98f1d20d43730c724df37a9592a8477b9d" ++
    "52aab82d3146b81d6d6ef8fca8f72ded68e5c59b745153ba540ff4c15708e785" ++
    "4f6f3f6bff61ea43f26e3a97d75f3cbdaee903c93172de2964fe521ae37b7071" ++
    "72737475767778797a7b7c7d7e7fd921454156f6d461e0e6bd8634a3d18c";

fn appendTestVint(list: *std.ArrayList(u8), allocator: Allocator, val_in: u64) !void {
    var v = val_in;
    while (true) {
        const low: u8 = @truncate(v & 0x7f);
        v >>= 7;
        if (v != 0) {
            try list.append(allocator, low | 0x80);
        } else {
            try list.append(allocator, low);
            return;
        }
    }
}

fn appendTestRar5Block(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    htype: u64,
    hflags: u64,
    data_size: ?u64,
    body: []const u8,
) !void {
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    try appendTestVint(&payload, allocator, htype);
    const flags = hflags | (if (data_size != null) rar5.hfl_data else 0);
    try appendTestVint(&payload, allocator, flags);
    if (data_size) |ds| try appendTestVint(&payload, allocator, ds);
    try payload.appendSlice(allocator, body);

    var size_buf: std.ArrayList(u8) = .empty;
    defer size_buf.deinit(allocator);
    try appendTestVint(&size_buf, allocator, payload.items.len);

    var crc_h = std.hash.Crc32.init();
    crc_h.update(size_buf.items);
    crc_h.update(payload.items);
    var crc_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_bytes, crc_h.final(), .little);

    try out.appendSlice(allocator, &crc_bytes);
    try out.appendSlice(allocator, size_buf.items);
    try out.appendSlice(allocator, payload.items);
}

test "RAR5 plain archive iteration, store extraction, CRC32 + BLAKE2sp, and symlink extra" {
    var raw: [fix_plain_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, fix_plain_hex);

    var r = Io.Reader.fixed(&raw);
    var arc = try Archive.openReader(testing.allocator, &r, .{});
    defer arc.deinit();

    try testing.expectEqual(Format.rar50, arc.format);
    try testing.expectEqual(@as(usize, 0), arc.sfx_offset);

    const e1 = (try arc.next()).?;
    try testing.expect(e1.is_dir);
    try testing.expectEqualStrings("docs", e1.name);

    const e2 = (try arc.next()).?;
    try testing.expect(!e2.is_dir);
    try testing.expectEqualStrings("docs/hello.txt", e2.name);
    try testing.expectEqual(@as(i96, 1_700_000_123 * 1_000_000_000), e2.mtime_ns.?);

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try arc.extractCurrent(&out.writer);
    try testing.expectEqualStrings("Hello from pure Zig 0.17.1 UnRAR!", out.writer.buffered());

    const e3 = (try arc.next()).?;
    try testing.expectEqualStrings("docs/link.txt", e3.name);
    try testing.expectEqual(rar5.RedirType.unix_symlink, e3.redir_type);
    try testing.expectEqualStrings("hello.txt", e3.redir_target.?);

    try testing.expect((try arc.next()) == null);
}

test "RAR5 SFX prefix scanning extracts embedded archive" {
    const stub = "MZ\x90\x00FakeSFXStubWithFalseRar!PrefixRar!\x1a\x00AndRealOne->";
    var buf: [stub.len + (fix_plain_hex.len / 2)]u8 = undefined;
    @memcpy(buf[0..stub.len], stub);
    _ = try std.fmt.hexToBytes(buf[stub.len..], fix_plain_hex);

    var r = Io.Reader.fixed(&buf);
    var arc = try Archive.openReader(testing.allocator, &r, .{});
    defer arc.deinit();

    try testing.expectEqual(@as(usize, stub.len), arc.sfx_offset);
    _ = (try arc.next()).?;
    const file_entry = (try arc.next()).?;
    try testing.expectEqualStrings("docs/hello.txt", file_entry.name);

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try arc.extractCurrent(&out.writer);
    try testing.expectEqualStrings("Hello from pure Zig 0.17.1 UnRAR!", out.writer.buffered());
}

test "RAR5 file-encrypted stored archive verifies MAC'd CRC32 & BLAKE2sp and rejects wrong password" {
    var raw: [fix_enc_file_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, fix_enc_file_hex);

    {
        var r_bad = Io.Reader.fixed(&raw);
        var arc_bad = try Archive.openReader(testing.allocator, &r_bad, .{ .password = "wrong" });
        defer arc_bad.deinit();
        _ = (try arc_bad.next()).?;
        var out_bad: Io.Writer.Allocating = .init(testing.allocator);
        defer out_bad.deinit();
        try testing.expectError(error.BadPassword, arc_bad.extractCurrent(&out_bad.writer));
    }

    {
        var r_ok = Io.Reader.fixed(&raw);
        var arc_ok = try Archive.openReader(testing.allocator, &r_ok, .{ .password = "secret-rar5" });
        defer arc_ok.deinit();

        const entry = (try arc_ok.next()).?;
        try testing.expect(entry.is_encrypted);
        try testing.expectEqualStrings("secret.txt", entry.name);

        var out: Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try arc_ok.extractCurrent(&out.writer);
        try testing.expectEqualStrings("Encrypted RAR5 stored data!", out.writer.buffered());
        try testing.expect((try arc_ok.next()) == null);
    }
}

test "RAR5 -hp header-encrypted archive decrypts headers and file payload" {
    var raw: [fix_hp_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, fix_hp_hex);

    {
        var r_no_pw = Io.Reader.fixed(&raw);
        try testing.expectError(error.MissingPassword, Archive.openReader(testing.allocator, &r_no_pw, .{}));
    }
    {
        var r_bad_pw = Io.Reader.fixed(&raw);
        try testing.expectError(
            error.BadPassword,
            Archive.openReader(testing.allocator, &r_bad_pw, .{ .password = "bad-pw" }),
        );
    }
    {
        var r_ok = Io.Reader.fixed(&raw);
        var arc = try Archive.openReader(testing.allocator, &r_ok, .{ .password = "secret-rar5" });
        defer arc.deinit();

        try testing.expect(arc.headers_encrypted);
        const entry = (try arc.next()).?;
        try testing.expectEqualStrings("secret.txt", entry.name);

        var out: Io.Writer.Allocating = .init(testing.allocator);
        defer out.deinit();
        try arc.extractCurrent(&out.writer);
        try testing.expectEqualStrings("Encrypted RAR5 stored data!", out.writer.buffered());
        try testing.expect((try arc.next()) == null);
    }
}

test "RAR5 multi-volume split file spanning two in-memory volumes" {
    const full_payload = "Multi-volume RAR5 payload split right across two volumes!";
    const split_at: usize = 26;
    const part1_data = full_payload[0..split_at];
    const part2_data = full_payload[split_at..];
    const full_crc = std.hash.Crc32.hash(full_payload);

    // Build Volume 1 (MHFL_VOLUME, HEAD_FILE with HFL_SPLITAFTER, HEAD_ENDARC with EHFL_NEXTVOLUME)
    var vol1: std.ArrayList(u8) = .empty;
    defer vol1.deinit(testing.allocator);
    try vol1.appendSlice(testing.allocator, &rar5.signature);
    try appendTestRar5Block(&vol1, testing.allocator, 1, 0, null, &.{0x01}); // HEAD_MAIN volume

    var f1_body: std.ArrayList(u8) = .empty;
    defer f1_body.deinit(testing.allocator);
    try appendTestVint(&f1_body, testing.allocator, 0); // file flags (no final crc yet)
    try appendTestVint(&f1_body, testing.allocator, full_payload.len);
    try appendTestVint(&f1_body, testing.allocator, 0o644);
    try appendTestVint(&f1_body, testing.allocator, 0); // comp_info = store
    try appendTestVint(&f1_body, testing.allocator, 1); // unix
    try appendTestVint(&f1_body, testing.allocator, "split.txt".len);
    try f1_body.appendSlice(testing.allocator, "split.txt");
    try appendTestRar5Block(&vol1, testing.allocator, 2, rar5.hfl_split_after, part1_data.len, f1_body.items);
    try vol1.appendSlice(testing.allocator, part1_data);
    try appendTestRar5Block(&vol1, testing.allocator, 5, 0, null, &.{0x01}); // ENDARC next_volume

    // Build Volume 2 (MHFL_VOLUME|MHFL_VOLNUMBER vol=1, HEAD_FILE with HFL_SPLITBEFORE + final CRC32, ENDARC)
    var vol2: std.ArrayList(u8) = .empty;
    defer vol2.deinit(testing.allocator);
    try vol2.appendSlice(testing.allocator, &rar5.signature);
    try appendTestRar5Block(&vol2, testing.allocator, 1, 0, null, &.{ 0x03, 0x01 });

    var f2_body: std.ArrayList(u8) = .empty;
    defer f2_body.deinit(testing.allocator);
    try appendTestVint(&f2_body, testing.allocator, rar5.fhfl_crc32);
    try appendTestVint(&f2_body, testing.allocator, full_payload.len);
    try appendTestVint(&f2_body, testing.allocator, 0o644);
    var crc_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_bytes, full_crc, .little);
    try f2_body.appendSlice(testing.allocator, &crc_bytes);
    try appendTestVint(&f2_body, testing.allocator, 0); // store
    try appendTestVint(&f2_body, testing.allocator, 1); // unix
    try appendTestVint(&f2_body, testing.allocator, "split.txt".len);
    try f2_body.appendSlice(testing.allocator, "split.txt");
    try appendTestRar5Block(&vol2, testing.allocator, 2, rar5.hfl_split_before, part2_data.len, f2_body.items);
    try vol2.appendSlice(testing.allocator, part2_data);
    try appendTestRar5Block(&vol2, testing.allocator, 5, 0, null, &.{0x00}); // final ENDARC

    const vols = [_][]const u8{ vol1.items, vol2.items };
    const mem_provider = volume.MemoryVolumeProvider{ .volumes = &vols };

    var r = Io.Reader.fixed(vol1.items);
    var arc = try Archive.openReader(testing.allocator, &r, .{
        .volume_provider = mem_provider.provider(),
    });
    defer arc.deinit();

    const entry = (try arc.next()).?;
    try testing.expectEqualStrings("split.txt", entry.name);
    try testing.expect(entry.split_after);

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try arc.extractCurrent(&out.writer);
    try testing.expectEqualStrings(full_payload, out.writer.buffered());
    try testing.expect((try arc.next()) == null);
}

test "RAR3 plain stored archive with Unicode encname and CRC32 verification" {
    const payload = "Hello from pure Zig RAR 3.x!";
    const crc = std.hash.Crc32.hash(payload);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(testing.allocator);

    // 7-byte RAR3 signature
    try raw.appendSlice(testing.allocator, &rar3.signature);

    // HEAD3_MAIN (13 bytes)
    var main_h: [13]u8 = @splat(0);
    main_h[2] = rar3.head3_main;
    std.mem.writeInt(u16, main_h[5..7], 13, .little);
    std.mem.writeInt(u16, main_h[0..2], @truncate(std.hash.Crc32.hash(main_h[2..])), .little);
    try raw.appendSlice(testing.allocator, &main_h);

    // HEAD3_FILE with LHD_UNICODE: "ab?\x00\x00\xc0\x00\xe9" -> "abé"
    const name_field = [_]u8{ 'a', 'b', '?', 0x00, 0x00, 0xc0, 0x00, 0xe9 };
    var fh: [32 + name_field.len]u8 = @splat(0);
    fh[2] = rar3.head3_file;
    std.mem.writeInt(u16, fh[3..5], rar3.lhd_unicode, .little);
    std.mem.writeInt(u16, fh[5..7], @intCast(fh.len), .little);
    std.mem.writeInt(u32, fh[7..11], payload.len, .little);
    std.mem.writeInt(u32, fh[11..15], payload.len, .little);
    fh[15] = 3; // unix
    std.mem.writeInt(u32, fh[16..20], crc, .little);
    fh[24] = 29; // UnpVer 29
    fh[25] = 0x30; // store
    std.mem.writeInt(u16, fh[26..28], name_field.len, .little);
    @memcpy(fh[32..], &name_field);
    std.mem.writeInt(u16, fh[0..2], @truncate(std.hash.Crc32.hash(fh[2..])), .little);
    try raw.appendSlice(testing.allocator, &fh);
    try raw.appendSlice(testing.allocator, payload);

    // HEAD3_ENDARC (7 bytes)
    var end_h: [7]u8 = @splat(0);
    end_h[2] = rar3.head3_endarc;
    std.mem.writeInt(u16, end_h[5..7], 7, .little);
    std.mem.writeInt(u16, end_h[0..2], @truncate(std.hash.Crc32.hash(end_h[2..])), .little);
    try raw.appendSlice(testing.allocator, &end_h);

    var r = Io.Reader.fixed(raw.items);
    var arc = try Archive.openReader(testing.allocator, &r, .{});
    defer arc.deinit();

    try testing.expectEqual(Format.rar30, arc.format);
    const entry = (try arc.next()).?;
    try testing.expectEqualStrings("ab\xc3\xa9", entry.name);

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try arc.extractCurrent(&out.writer);
    try testing.expectEqualStrings(payload, out.writer.buffered());
    try testing.expect((try arc.next()) == null);
}

test "RAR5 archive comment (CMT service block) extraction and 0x1A trimming" {
    const cmt_payload = "Pure Zig UnRAR archive comment!\x1aIgnored trailing";
    const cmt_crc = std.hash.Crc32.hash(cmt_payload);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(testing.allocator);
    try raw.appendSlice(testing.allocator, &rar5.signature);
    try appendTestRar5Block(&raw, testing.allocator, 1, 0, null, &.{0x00}); // HEAD_MAIN

    // HEAD_SERVICE (type=3) named "CMT", stored
    var cmt_body: std.ArrayList(u8) = .empty;
    defer cmt_body.deinit(testing.allocator);
    try appendTestVint(&cmt_body, testing.allocator, rar5.fhfl_crc32);
    try appendTestVint(&cmt_body, testing.allocator, cmt_payload.len);
    try appendTestVint(&cmt_body, testing.allocator, 0);
    var crc_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_bytes, cmt_crc, .little);
    try cmt_body.appendSlice(testing.allocator, &crc_bytes);
    try appendTestVint(&cmt_body, testing.allocator, 0); // store
    try appendTestVint(&cmt_body, testing.allocator, 1); // unix
    try appendTestVint(&cmt_body, testing.allocator, 3);
    try cmt_body.appendSlice(testing.allocator, "CMT");
    try appendTestRar5Block(&raw, testing.allocator, 3, 0, cmt_payload.len, cmt_body.items);
    try raw.appendSlice(testing.allocator, cmt_payload);

    try appendTestRar5Block(&raw, testing.allocator, 5, 0, null, &.{0x00}); // HEAD_ENDARC

    var r = Io.Reader.fixed(raw.items);
    var arc = try Archive.openReader(testing.allocator, &r, .{});
    defer arc.deinit();

    const cmt = (try arc.readComment()).?;
    try testing.expectEqualStrings("Pure Zig UnRAR archive comment!", cmt);
    try testing.expectEqualStrings(cmt, arc.comment().?);
}

test "RAR 2.0 encrypted stored file uses Crypt20 and verifies CRC32" {
    const pwd = "rar20-password";
    const plain = "RAR 2.0 Crypt20 block test!";
    const crc = std.hash.Crc32.hash(plain);

    // Pad to 16-byte Crypt20 block boundary and encrypt
    var enc_buf: [32]u8 = @splat(0);
    @memcpy(enc_buf[0..plain.len], plain);
    var enc_cipher = crypto.Crypt20.init(pwd);
    enc_cipher.encryptBlock(enc_buf[0..16]);
    enc_cipher.encryptBlock(enc_buf[16..32]);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(testing.allocator);
    try raw.appendSlice(testing.allocator, &rar3.signature);

    var main_h: [13]u8 = @splat(0);
    main_h[2] = rar3.head3_main;
    std.mem.writeInt(u16, main_h[5..7], 13, .little);
    std.mem.writeInt(u16, main_h[0..2], @truncate(std.hash.Crc32.hash(main_h[2..])), .little);
    try raw.appendSlice(testing.allocator, &main_h);

    const fname = "old.txt";
    var fh: [32 + fname.len]u8 = @splat(0);
    fh[2] = rar3.head3_file;
    std.mem.writeInt(u16, fh[3..5], rar3.lhd_password, .little);
    std.mem.writeInt(u16, fh[5..7], @intCast(fh.len), .little);
    std.mem.writeInt(u32, fh[7..11], enc_buf.len, .little);
    std.mem.writeInt(u32, fh[11..15], plain.len, .little);
    fh[15] = 3; // unix
    std.mem.writeInt(u32, fh[16..20], crc, .little);
    fh[24] = 20; // UnpVer 20 (RAR 2.0!)
    fh[25] = 0x30; // store
    std.mem.writeInt(u16, fh[26..28], fname.len, .little);
    @memcpy(fh[32..], fname);
    std.mem.writeInt(u16, fh[0..2], @truncate(std.hash.Crc32.hash(fh[2..])), .little);
    try raw.appendSlice(testing.allocator, &fh);
    try raw.appendSlice(testing.allocator, &enc_buf);

    var end_h: [7]u8 = @splat(0);
    end_h[2] = rar3.head3_endarc;
    std.mem.writeInt(u16, end_h[5..7], 7, .little);
    std.mem.writeInt(u16, end_h[0..2], @truncate(std.hash.Crc32.hash(end_h[2..])), .little);
    try raw.appendSlice(testing.allocator, &end_h);

    var r = Io.Reader.fixed(raw.items);
    var arc = try Archive.openReader(testing.allocator, &r, .{ .password = pwd });
    defer arc.deinit();

    const entry = (try arc.next()).?;
    try testing.expectEqualStrings("old.txt", entry.name);
    try testing.expect(entry.is_encrypted);
    try testing.expectEqual(@as(u16, 20), entry.unp_ver);

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try arc.extractCurrent(&out.writer);
    try testing.expectEqualStrings(plain, out.writer.buffered());
}
