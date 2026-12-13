//! Pure Zig UnRAR library module (`@import("unrar")`).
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

pub const bit_reader = @import("bit_reader.zig");
pub const blake2sp = @import("blake2sp.zig");
pub const crypto = @import("crypto.zig");
pub const rar5_headers = @import("rar5_headers.zig");
pub const rar3_headers = @import("rar3_headers.zig");
pub const huffman = @import("huffman.zig");
pub const window = @import("window.zig");
pub const unpack50 = @import("unpack50.zig");
pub const rarvm = @import("rarvm.zig");
pub const ppmd = @import("ppmd.zig");
pub const unpack30 = @import("unpack30.zig");
pub const unpack20 = @import("unpack20.zig");
pub const volume = @import("volume.zig");
pub const extract = @import("extract.zig");
pub const archive = @import("archive.zig");

pub const Blake2sp = blake2sp.Blake2sp;
pub const Archive = archive.Archive;
pub const ArchiveError = archive.ArchiveError;
pub const OpenOptions = archive.OpenOptions;
pub const Entry = archive.Entry;
pub const Format = archive.Format;
pub const HostOs = rar5_headers.HostOs;
pub const RedirType = rar5_headers.RedirType;
pub const VolumeHandle = volume.VolumeHandle;
pub const VolumeProvider = volume.VolumeProvider;
pub const MemoryVolumeProvider = volume.MemoryVolumeProvider;
pub const FsVolumeProvider = volume.FsVolumeProvider;
pub const ExtractDirOptions = extract.ExtractDirOptions;
pub const ExtractStats = extract.ExtractStats;
pub const OverwriteMode = extract.OverwriteMode;

test {
    std.testing.refAllDecls(@This());
    _ = @import("fuzz_tests.zig");
}
