//! Circular sliding dictionary window supporting power-of-two RAR5 and
//! fractional RAR7 dictionary sizes (`unpack.cpp`, `unpackinline.cpp`).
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

pub const min_alloc_size: usize = 0x4_0000; // 256 KiB (`unpack.cpp:85`)
pub const unpack_max_write: usize = 0x40_0000; // 4 MiB (`UNPACK_MAX_WRITE`)
pub const max_lz_match: usize = 0x1001;
pub const max_inc_lz_match: usize = max_lz_match + 3; // 0x1004

pub const WindowError = error{
    DictionaryTooLarge,
    InvalidSolidWindowGrowth,
} || Allocator.Error;

pub const Window = struct {
    allocator: Allocator,
    buf: []u8 = &.{},
    max_win_size: usize = 0,
    unp_ptr: usize = 0,
    wr_ptr: usize = 0,
    prev_ptr: usize = 0,
    write_border: usize = 0,
    first_win_done: bool = false,

    pub fn init(allocator: Allocator) Window {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Window) void {
        if (self.buf.len > 0) {
            self.allocator.free(self.buf);
            self.buf = &.{};
        }
        self.max_win_size = 0;
    }

    /// Configures and allocates (or reuses) the sliding dictionary for `req_win_size`,
    /// respecting `max_dict_size` and solid-stream invariants (`unpack.cpp:78-157`).
    pub fn configure(
        self: *Window,
        req_win_size: u64,
        max_dict_size: u64,
        solid: bool,
    ) WindowError!void {
        if (req_win_size > max_dict_size) return error.DictionaryTooLarge;

        const clamped_u64 = @max(req_win_size, @as(u64, min_alloc_size));
        if (clamped_u64 > std.math.maxInt(usize)) return error.DictionaryTooLarge;
        const target_size: usize = @intCast(clamped_u64);

        if (!solid or self.buf.len == 0) {
            self.max_win_size = target_size;
        }

        if (target_size > self.buf.len) {
            if (solid and self.buf.len != 0) return error.InvalidSolidWindowGrowth;
            if (self.buf.len > 0) {
                self.allocator.free(self.buf);
                self.buf = &.{};
            }
            self.buf = try self.allocator.alloc(u8, target_size);
            @memset(self.buf, 0);
        }

        if (!solid) {
            self.unp_ptr = 0;
            self.wr_ptr = 0;
            self.prev_ptr = 0;
            self.first_win_done = false;
            self.write_border = @min(self.max_win_size, unpack_max_write);
        }
    }

    /// Wraps a position that may have stepped past `max_win_size` (works for
    /// non-power-of-two RAR7 fractional dictionaries as well as power-of-two RAR5).
    pub inline fn wrapUp(self: *const Window, pos: usize) usize {
        return if (pos >= self.max_win_size) pos - self.max_win_size else pos;
    }

    /// Computes modular forward distance `(end - start) mod max_win_size`.
    pub inline fn distanceMod(self: *const Window, end_pos: usize, start_pos: usize) usize {
        return if (end_pos >= start_pos)
            end_pos - start_pos
        else
            (self.max_win_size - start_pos) + end_pos;
    }

    pub inline fn putByte(self: *Window, b: u8) void {
        self.buf[self.unp_ptr] = b;
        self.unp_ptr += 1;
    }

    /// Copies `length` bytes from `distance` bytes behind `unp_ptr` into the window
    /// (`unpackinline.cpp:13-112`), supporting overlapping RLE copies and wrap-around.
    pub fn copyString(self: *Window, length_in: usize, distance: usize) void {
        var length = length_in;
        if (length == 0) return;

        var src_ptr: usize = undefined;
        if (distance > self.unp_ptr) {
            if (distance > self.max_win_size or !self.first_win_done) {
                while (length > 0) : (length -= 1) {
                    self.buf[self.unp_ptr] = 0;
                    self.unp_ptr = self.wrapUp(self.unp_ptr + 1);
                }
                return;
            }
            src_ptr = self.max_win_size - (distance - self.unp_ptr);
        } else {
            src_ptr = self.unp_ptr - distance;
        }

        const safe_limit = self.max_win_size -| max_inc_lz_match;
        if (src_ptr < safe_limit and self.unp_ptr < safe_limit and length <= max_inc_lz_match) {
            var dst = self.unp_ptr;
            var src = src_ptr;
            self.unp_ptr += length;
            if (distance >= length) {
                @memcpy(self.buf[dst .. dst + length], self.buf[src .. src + length]);
            } else {
                // Overlapping RLE copy must proceed byte-by-byte
                while (length > 0) : (length -= 1) {
                    self.buf[dst] = self.buf[src];
                    dst += 1;
                    src += 1;
                }
            }
            return;
        }

        while (length > 0) : (length -= 1) {
            self.buf[self.unp_ptr] = self.buf[src_ptr];
            src_ptr = self.wrapUp(src_ptr + 1);
            self.unp_ptr = self.wrapUp(self.unp_ptr + 1);
        }
    }

    /// Copies `out.len` bytes starting at circular offset `start` into linear slice `out`.
    pub fn copyOut(self: *const Window, start: usize, out: []u8) void {
        if (out.len == 0) return;
        const first_part = @min(out.len, self.max_win_size - start);
        @memcpy(out[0..first_part], self.buf[start .. start + first_part]);
        if (first_part < out.len) {
            const rem = out.len - first_part;
            @memcpy(out[first_part..], self.buf[0..rem]);
        }
    }
};

test "Window overlapping RLE copy, wrap-around, and DictionaryTooLarge guard" {
    var win = Window.init(testing.allocator);
    defer win.deinit();

    // Guard check
    try testing.expectError(error.DictionaryTooLarge, win.configure(1024 * 1024, 512 * 1024, false));

    // Configure 256 KiB window (min_alloc_size)
    try win.configure(128 * 1024, 512 * 1024, false);
    try testing.expectEqual(@as(usize, min_alloc_size), win.max_win_size);

    // Emit "abc" then overlapping repeat distance=3, length=7 -> "abcabcabca"
    win.putByte('a');
    win.putByte('b');
    win.putByte('c');
    win.copyString(7, 3);

    var out: [10]u8 = undefined;
    win.copyOut(0, &out);
    try testing.expectEqualStrings("abcabcabca", &out);

    // Wrap-around test near end of fractional-style non-power-of-two window
    try win.configure(3 * 128 * 1024, 1024 * 1024, false); // 384 KiB (non-power-of-two!)
    try testing.expectEqual(@as(usize, 384 * 1024), win.max_win_size);
    win.unp_ptr = win.max_win_size - 2;
    win.putByte('X');
    win.putByte('Y');
    win.unp_ptr = win.wrapUp(win.unp_ptr);
    win.first_win_done = true;
    win.copyString(4, 2); // copies "XYXY" across boundary into indices 0..4
    var wrapped: [6]u8 = undefined;
    win.copyOut(win.max_win_size - 2, &wrapped);
    try testing.expectEqualStrings("XYXYXY", &wrapped);
}
