//! RAR 3.x PPMd Variant H range coder, 12-byte offset-addressed SubAllocator,
//! SEE2 contexts, and order-context model (`coder.cpp`, `suballoc.cpp`, `model.cpp`).
//!
//! All internal PPMd heap links use `u32` byte offsets (`0` = null) inside a single
//! bounds-checked slice, preserving the exact 12-byte `UNIT_SIZE` of the original
//! 32-bit algorithm with zero pointer casts or alignment hazards.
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

const int_bits: u5 = 7;
const period_bits: u5 = 7;
const tot_bits: u5 = int_bits + period_bits; // 14
const interval: u16 = 1 << int_bits; // 128
const bin_scale: u16 = 1 << tot_bits; // 16384
const max_freq: u16 = 124;
const max_o: usize = 64;
const top_range: u32 = 1 << 24;
const bot_range: u32 = 1 << 15;

const n1: usize = 4;
const n2: usize = 4;
const n3: usize = 4;
const n4: usize = (128 + 3 - 1 * n1 - 2 * n2 - 3 * n3) / 4; // 26
const n_indexes: usize = n1 + n2 + n3 + n4; // 38
const unit_size: u32 = 12;
const state_size: u32 = 6; // 2 States == 1 Unit (12 bytes)
const heap_base: u32 = unit_size; // offset 0 is reserved as null

const exp_escape = [16]u8{ 25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2 };
const init_bin_esc = [8]u16{ 0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051 };

pub const ByteReader = struct {
    ctx: *anyopaque,
    getCharFn: *const fn (ctx: *anyopaque) u8,

    pub inline fn getChar(self: ByteReader) u8 {
        return self.getCharFn(self.ctx);
    }
};

const RangeCoder = struct {
    low: u32 = 0,
    code: u32 = 0,
    range: u32 = 0xffff_ffff,
    low_count: u32 = 0,
    high_count: u32 = 0,
    scale: u32 = 1,

    fn initDecoder(self: *RangeCoder, reader: ByteReader) void {
        self.low = 0;
        self.code = 0;
        self.range = 0xffff_ffff;
        var i: usize = 0;
        while (i < 4) : (i += 1) {
            self.code = (self.code << 8) | @as(u32, reader.getChar());
        }
    }

    inline fn normalize(self: *RangeCoder, reader: ByteReader) void {
        while (true) {
            if ((self.low ^ (self.low +% self.range)) < top_range) {
                self.code = (self.code << 8) | @as(u32, reader.getChar());
                self.range <<= 8;
                self.low <<= 8;
            } else if (self.range < bot_range) {
                self.range = (0 -% self.low) & (bot_range - 1);
                self.code = (self.code << 8) | @as(u32, reader.getChar());
                self.range <<= 8;
                self.low <<= 8;
            } else {
                break;
            }
        }
    }

    inline fn getCurrentCount(self: *RangeCoder) u32 {
        if (self.scale == 0) return std.math.maxInt(u32);
        self.range /= self.scale;
        if (self.range == 0) return std.math.maxInt(u32);
        return (self.code -% self.low) / self.range;
    }

    inline fn getCurrentShiftCount(self: *RangeCoder, comptime shift: u5) u32 {
        self.range >>= shift;
        if (self.range == 0) return std.math.maxInt(u32);
        return (self.code -% self.low) / self.range;
    }

    inline fn decode(self: *RangeCoder) void {
        self.low +%= self.range *% self.low_count;
        self.range *%= (self.high_count -% self.low_count);
    }
};

const See2Context = struct {
    summ: u16 = 0,
    shift: u8 = period_bits - 4,
    count: u8 = 4,

    fn initVal(self: *See2Context, val: u16) void {
        self.shift = period_bits - 4;
        self.summ = val << @intCast(self.shift);
        self.count = 4;
    }

    fn getMean(self: *See2Context) u32 {
        const sh: u4 = @intCast(@min(self.shift, 15));
        const ret_val: u16 = self.summ >> sh;
        self.summ -%= ret_val;
        return @as(u32, ret_val) + @as(u32, if (ret_val == 0) 1 else 0);
    }

    fn update(self: *See2Context) void {
        if (self.shift < period_bits) {
            self.count -%= 1;
            if (self.count == 0) {
                self.summ +%= self.summ;
                const sh: u3 = @intCast(@min(self.shift, 7));
                self.count = @as(u8, 3) << sh;
                self.shift += 1;
            }
        }
    }
};

const State = struct {
    symbol: u8 = 0,
    freq: u8 = 0,
    successor: u32 = 0,
};

const SubAllocator = struct {
    allocator: Allocator,
    heap: []u8 = &.{},
    sub_alloc_size: u32 = 0,
    glue_count: u8 = 0,
    p_text: u32 = 0,
    units_start: u32 = 0,
    fake_units_start: u32 = 0,
    lo_unit: u32 = 0,
    hi_unit: u32 = 0,
    heap_end: u32 = 0,
    free_list: [n_indexes]u32 = @splat(0),
    indx2units: [n_indexes]u8 = @splat(0),
    units2indx: [128]u8 = @splat(0),

    fn init(allocator: Allocator) SubAllocator {
        return .{ .allocator = allocator };
    }

    fn stop(self: *SubAllocator) void {
        if (self.heap.len > 0) {
            self.allocator.free(self.heap);
            self.heap = &.{};
        }
        self.sub_alloc_size = 0;
    }

    fn start(self: *SubAllocator, sa_size_mb: u32, max_mb_limit: u32) Allocator.Error!void {
        const clamped_mb: u32 = @max(1, @min(sa_size_mb, @max(1, max_mb_limit)));
        const t: u32 = clamped_mb << 20;
        if (self.sub_alloc_size == t and self.heap.len > 0) return;

        self.stop();
        const alloc_size: usize = @as(usize, heap_base) + @as(usize, t) + @as(usize, 2 * unit_size);
        self.heap = try self.allocator.alloc(u8, alloc_size);
        @memset(self.heap, 0);
        self.heap_end = @intCast(alloc_size - unit_size);
        self.sub_alloc_size = t;
    }

    fn initSubAllocator(self: *SubAllocator) void {
        self.free_list = @splat(0);
        self.p_text = heap_base;

        const size2: u32 = unit_size * ((self.sub_alloc_size / 8 / unit_size) * 7);
        const size1: u32 = self.sub_alloc_size - size2;
        const real_size1: u32 = (size1 / unit_size) * unit_size + unit_size;

        self.units_start = heap_base + real_size1;
        self.lo_unit = self.units_start;
        self.fake_units_start = heap_base + size1;
        self.hi_unit = self.lo_unit + size2;

        var i: usize = 0;
        var k: u8 = 1;
        while (i < n1) : ({
            i += 1;
            k += 1;
        }) self.indx2units[i] = k;
        k += 1;
        while (i < n1 + n2) : ({
            i += 1;
            k += 2;
        }) self.indx2units[i] = k;
        k += 1;
        while (i < n1 + n2 + n3) : ({
            i += 1;
            k += 3;
        }) self.indx2units[i] = k;
        k += 1;
        while (i < n_indexes) : ({
            i += 1;
            k += 4;
        }) self.indx2units[i] = k;

        self.glue_count = 0;
        var u_i: usize = 0;
        var u_k: usize = 0;
        while (u_k < 128) : (u_k += 1) {
            if (self.indx2units[u_i] < u_k + 1) u_i += 1;
            self.units2indx[u_k] = @intCast(u_i);
        }
    }

    inline fn u2b(nu: u32) u32 {
        return nu * unit_size;
    }

    inline fn readU16(self: *const SubAllocator, off: u32) u16 {
        return std.mem.readInt(u16, self.heap[off..][0..2], .little);
    }

    inline fn writeU16(self: *SubAllocator, off: u32, v: u16) void {
        std.mem.writeInt(u16, self.heap[off..][0..2], v, .little);
    }

    inline fn readU32(self: *const SubAllocator, off: u32) u32 {
        return std.mem.readInt(u32, self.heap[off..][0..4], .little);
    }

    inline fn writeU32(self: *SubAllocator, off: u32, v: u32) void {
        std.mem.writeInt(u32, self.heap[off..][0..4], v, .little);
    }

    inline fn readState(self: *const SubAllocator, off: u32) State {
        return .{
            .symbol = self.heap[off],
            .freq = self.heap[off + 1],
            .successor = self.readU32(off + 2),
        };
    }

    inline fn writeState(self: *SubAllocator, off: u32, s: State) void {
        self.heap[off] = s.symbol;
        self.heap[off + 1] = s.freq;
        self.writeU32(off + 2, s.successor);
    }

    inline fn swapStates(self: *SubAllocator, off1: u32, off2: u32) void {
        const s1 = self.readState(off1);
        const s2 = self.readState(off2);
        self.writeState(off1, s2);
        self.writeState(off2, s1);
    }

    // Context field accessors (12 bytes):
    // +0..2: num_stats (u16)
    // +2..4: summ_freq (u16)  [when num_stats != 1]  OR one_state.{symbol,freq} [when num_stats == 1]
    // +4..8: stats (u32)      [when num_stats != 1]  OR one_state.successor     [when num_stats == 1]
    // +8..12: suffix (u32)
    inline fn ctxNumStats(self: *const SubAllocator, ctx: u32) u16 {
        return self.readU16(ctx);
    }
    inline fn setCtxNumStats(self: *SubAllocator, ctx: u32, v: u16) void {
        self.writeU16(ctx, v);
    }
    inline fn ctxSummFreq(self: *const SubAllocator, ctx: u32) u16 {
        return self.readU16(ctx + 2);
    }
    inline fn setCtxSummFreq(self: *SubAllocator, ctx: u32, v: u16) void {
        self.writeU16(ctx + 2, v);
    }
    inline fn ctxStats(self: *const SubAllocator, ctx: u32) u32 {
        return self.readU32(ctx + 4);
    }
    inline fn setCtxStats(self: *SubAllocator, ctx: u32, v: u32) void {
        self.writeU32(ctx + 4, v);
    }
    inline fn ctxOneStateOff(ctx: u32) u32 {
        return ctx + 2;
    }
    inline fn ctxSuffix(self: *const SubAllocator, ctx: u32) u32 {
        return self.readU32(ctx + 8);
    }
    inline fn setCtxSuffix(self: *SubAllocator, ctx: u32, v: u32) void {
        self.writeU32(ctx + 8, v);
    }

    inline fn insertNode(self: *SubAllocator, p: u32, indx: usize) void {
        self.writeU32(p, self.free_list[indx]);
        self.free_list[indx] = p;
    }

    inline fn removeNode(self: *SubAllocator, indx: usize) u32 {
        const ret = self.free_list[indx];
        self.free_list[indx] = self.readU32(ret);
        return ret;
    }

    fn splitBlock(self: *SubAllocator, pv: u32, old_indx: usize, new_indx: usize) void {
        var u_diff: usize = @as(usize, self.indx2units[old_indx]) - @as(usize, self.indx2units[new_indx]);
        var p: u32 = pv + u2b(self.indx2units[new_indx]);
        var i: usize = self.units2indx[u_diff - 1];
        if (self.indx2units[i] != u_diff) {
            i -= 1;
            self.insertNode(p, i);
            const step: usize = self.indx2units[i];
            p += u2b(@intCast(step));
            u_diff -= step;
        }
        self.insertNode(p, self.units2indx[u_diff - 1]);
    }

    // Doubly-linked MemBlk sentinel at offset 0 (not in heap_base..heap_end) using local head/tail
    fn glueFreeBlocks(self: *SubAllocator) void {
        if (self.lo_unit != self.hi_unit) {
            self.heap[self.lo_unit] = 0;
        }

        // Use a sentinel at offset 0 (first 12 bytes of heap are reserved & never allocated!)
        const s0: u32 = 0;
        self.writeU32(s0 + 4, s0); // s0.next = s0
        self.writeU32(s0 + 8, s0); // s0.prev = s0

        var i: usize = 0;
        while (i < n_indexes) : (i += 1) {
            while (self.free_list[i] != 0) {
                const p = self.removeNode(i);
                // insertAt(s0)
                const s0_next = self.readU32(s0 + 4);
                self.writeU32(p + 8, s0);
                self.writeU32(p + 4, s0_next);
                self.writeU32(s0_next + 8, p);
                self.writeU32(s0 + 4, p);
                self.writeU16(p, 0xffff); // Stamp
                self.writeU16(p + 2, self.indx2units[i]); // NU
            }
        }

        var p = self.readU32(s0 + 4);
        while (p != s0) : (p = self.readU32(p + 4)) {
            while (true) {
                const p_nu: u32 = self.readU16(p + 2);
                const p1: u32 = p + u2b(p_nu);
                if (p1 > self.heap_end) break;
                if (self.readU16(p1) != 0xffff) break;
                const p1_nu: u32 = self.readU16(p1 + 2);
                if (p_nu + p1_nu >= 0x1_0000) break;

                // remove p1
                const p1_prev = self.readU32(p1 + 8);
                const p1_next = self.readU32(p1 + 4);
                self.writeU32(p1_prev + 4, p1_next);
                self.writeU32(p1_next + 8, p1_prev);
                self.writeU16(p + 2, @intCast(p_nu + p1_nu));
            }
        }

        while (true) {
            var cur = self.readU32(s0 + 4);
            if (cur == s0) break;
            const cur_prev = self.readU32(cur + 8);
            const cur_next = self.readU32(cur + 4);
            self.writeU32(cur_prev + 4, cur_next);
            self.writeU32(cur_next + 8, cur_prev);

            var sz: usize = self.readU16(cur + 2);
            while (sz > 128) : ({
                sz -= 128;
                cur += u2b(128);
            }) {
                self.insertNode(cur, n_indexes - 1);
            }
            var idx: usize = self.units2indx[sz - 1];
            if (self.indx2units[idx] != sz) {
                idx -= 1;
                const k = sz - self.indx2units[idx];
                self.insertNode(cur + u2b(@intCast(sz - k)), k - 1);
            }
            self.insertNode(cur, idx);
        }
    }

    fn allocUnitsRare(self: *SubAllocator, indx: usize) u32 {
        if (self.glue_count == 0) {
            self.glue_count = 255;
            self.glueFreeBlocks();
            if (self.free_list[indx] != 0) return self.removeNode(indx);
        }
        var i = indx;
        while (true) {
            i += 1;
            if (i == n_indexes) {
                self.glue_count -%= 1;
                const bytes = u2b(self.indx2units[indx]);
                if (self.fake_units_start > self.p_text + bytes) {
                    self.fake_units_start -= bytes;
                    self.units_start -= bytes;
                    return self.units_start;
                }
                return 0;
            }
            if (self.free_list[i] != 0) break;
        }
        const ret = self.removeNode(i);
        self.splitBlock(ret, i, indx);
        return ret;
    }

    fn allocUnits(self: *SubAllocator, nu: usize) u32 {
        const indx = self.units2indx[nu - 1];
        if (self.free_list[indx] != 0) return self.removeNode(indx);
        const ret = self.lo_unit;
        const step = u2b(self.indx2units[indx]);
        if (self.lo_unit + step <= self.hi_unit) {
            self.lo_unit += step;
            return ret;
        }
        return self.allocUnitsRare(indx);
    }

    fn allocContext(self: *SubAllocator) u32 {
        if (self.hi_unit != self.lo_unit) {
            self.hi_unit -= unit_size;
            return self.hi_unit;
        }
        if (self.free_list[0] != 0) return self.removeNode(0);
        return self.allocUnitsRare(0);
    }

    fn expandUnits(self: *SubAllocator, old_ptr: u32, old_nu: usize) u32 {
        const old_indx = self.units2indx[old_nu - 1];
        const new_indx = self.units2indx[old_nu];
        if (old_indx == new_indx) return old_ptr;
        const ptr = self.allocUnits(old_nu + 1);
        if (ptr != 0) {
            const bytes = u2b(@intCast(old_nu));
            @memcpy(self.heap[ptr .. ptr + bytes], self.heap[old_ptr .. old_ptr + bytes]);
            self.insertNode(old_ptr, old_indx);
        }
        return ptr;
    }

    fn shrinkUnits(self: *SubAllocator, old_ptr: u32, old_nu: usize, new_nu: usize) u32 {
        const old_indx = self.units2indx[old_nu - 1];
        const new_indx = self.units2indx[new_nu - 1];
        if (old_indx == new_indx) return old_ptr;
        if (self.free_list[new_indx] != 0) {
            const ptr = self.removeNode(new_indx);
            const bytes = u2b(@intCast(new_nu));
            @memcpy(self.heap[ptr .. ptr + bytes], self.heap[old_ptr .. old_ptr + bytes]);
            self.insertNode(old_ptr, old_indx);
            return ptr;
        } else {
            self.splitBlock(old_ptr, old_indx, new_indx);
            return old_ptr;
        }
    }

    fn freeUnits(self: *SubAllocator, ptr: u32, old_nu: usize) void {
        self.insertNode(ptr, self.units2indx[old_nu - 1]);
    }
};

    pub const ModelPPM = struct {
    sub: SubAllocator,
    max_mem_mb: u32 = 64,
    coder: RangeCoder = .{},
    see2_cont: [25][16]See2Context = undefined,
    dummy_see2: See2Context = .{ .shift = period_bits },

    min_context: u32 = 0,
    max_context: u32 = 0,
    found_state: u32 = 0,

    num_masked: i32 = 0,
    init_esc: i32 = 0,
    order_fall: i32 = 0,
    max_order: i32 = 0,
    run_length: i32 = 0,
    init_rl: i32 = 0,

    char_mask: [256]u8 = @splat(0),
    ns2indx: [256]u8 = @splat(0),
    ns2bsindx: [256]u8 = @splat(0),
    hb2flag: [256]u8 = @splat(0),

    esc_count: u8 = 1,
    prev_success: u8 = 0,
    hi_bits_flag: u8 = 0,
    bin_summ: [128][64]u16 = undefined,

    pub fn init(allocator: Allocator) ModelPPM {
        return .{
            .sub = SubAllocator.init(allocator),
        };
    }

    pub fn deinit(self: *ModelPPM) void {
        self.sub.stop();
    }

    pub fn cleanUp(self: *ModelPPM) void {
        self.sub.stop();
        self.min_context = 0;
        self.max_context = 0;
        self.found_state = 0;
    }

    /// Initializes or resumes PPMd Variant H decoding from the RAR 3.x stream (`model.cpp:579-607`).
    pub fn decodeInit(self: *ModelPPM, reader: ByteReader, esc_char: *u8) Allocator.Error!bool {
        const raw_order: u8 = reader.getChar();
        const reset = (raw_order & 0x20) != 0;

        var max_mb: u8 = 0;
        if (reset) {
            max_mb = reader.getChar();
        } else if (self.sub.sub_alloc_size == 0) {
            return false;
        }
        if ((raw_order & 0x40) != 0) {
            esc_char.* = reader.getChar();
        }
        self.coder.initDecoder(reader);
        if (reset) {
            var order: i32 = @as(i32, raw_order & 0x1f) + 1;
            if (order > 16) order = 16 + (order - 16) * 3;
            if (order == 1) {
                self.sub.stop();
                return false;
            }
            try self.sub.start(@as(u32, max_mb) + 1, self.max_mem_mb);
            if (!self.startModelRare(order)) return false;
        }
        return self.min_context != 0;
    }

    /// Decodes one byte from the PPMd stream, returning `-1` on corrupt data (`model.cpp:610-649`).
    pub fn decodeChar(self: *ModelPPM, reader: ByteReader) i16 {
        if (self.min_context <= self.sub.p_text or self.min_context > self.sub.heap_end) return -1;

        if (self.sub.ctxNumStats(self.min_context) != 1) {
            const stats = self.sub.ctxStats(self.min_context);
            if (stats <= self.sub.p_text or stats > self.sub.heap_end) return -1;
            if (!self.decodeSymbol1(self.min_context)) return -1;
        } else {
            if (!self.decodeBinSymbol(self.min_context)) return -1;
        }
        self.coder.decode();

        while (self.found_state == 0) {
            self.coder.normalize(reader);
            while (true) {
                self.order_fall += 1;
                self.min_context = self.sub.ctxSuffix(self.min_context);
                if (self.min_context <= self.sub.p_text or self.min_context > self.sub.heap_end) return -1;
                if (@as(i32, self.sub.ctxNumStats(self.min_context)) != self.num_masked) break;
            }
            if (!self.decodeSymbol2(self.min_context)) return -1;
            self.coder.decode();
        }

        const found = self.sub.readState(self.found_state);
        const sym: i16 = found.symbol;
        if (self.order_fall == 0 and found.successor > self.sub.p_text) {
            self.min_context = found.successor;
            self.max_context = found.successor;
        } else {
            if (!self.updateModel()) return -1;
            if (self.esc_count == 0) {
                self.esc_count = 1;
                self.char_mask = @splat(0);
            }
        }
        self.coder.normalize(reader);
        return sym;
    }

    fn restartModelRare(self: *ModelPPM) bool {
        self.char_mask = @splat(0);
        self.sub.initSubAllocator();
        self.init_rl = -(if (self.max_order < 12) self.max_order else 12) - 1;

        const root = self.sub.allocContext();
        if (root == 0) return false;
        self.min_context = root;
        self.max_context = root;
        self.sub.setCtxSuffix(root, 0);
        self.order_fall = self.max_order;
        self.sub.setCtxNumStats(root, 256);
        self.sub.setCtxSummFreq(root, 257);

        const stats = self.sub.allocUnits(128);
        if (stats == 0) return false;
        self.found_state = stats;
        self.sub.setCtxStats(root, stats);

        self.run_length = self.init_rl;
        self.prev_success = 0;

        var i: usize = 0;
        while (i < 256) : (i += 1) {
            self.sub.writeState(stats + @as(u32, @intCast(i)) * state_size, .{
                .symbol = @intCast(i),
                .freq = 1,
                .successor = 0,
            });
        }

        i = 0;
        while (i < 128) : (i += 1) {
            var k: usize = 0;
            while (k < 8) : (k += 1) {
                const val: u16 = bin_scale - @as(u16, @intCast(init_bin_esc[k] / @as(u16, @intCast(i + 2))));
                var m: usize = 0;
                while (m < 64) : (m += 8) {
                    self.bin_summ[i][k + m] = val;
                }
            }
        }

        i = 0;
        while (i < 25) : (i += 1) {
            var k: usize = 0;
            while (k < 16) : (k += 1) {
                self.see2_cont[i][k].initVal(@intCast(5 * i + 10));
            }
        }
        return true;
    }

    fn startModelRare(self: *ModelPPM, order: i32) bool {
        self.esc_count = 1;
        self.max_order = order;
        if (!self.restartModelRare()) return false;

        self.ns2bsindx[0] = 0;
        self.ns2bsindx[1] = 2;
        @memset(self.ns2bsindx[2..11], 4);
        @memset(self.ns2bsindx[11..256], 6);

        var i: usize = 0;
        while (i < 3) : (i += 1) self.ns2indx[i] = @intCast(i);
        var m: u8 = 3;
        var k: usize = 1;
        var step: usize = 1;
        while (i < 256) : (i += 1) {
            self.ns2indx[i] = m;
            k -= 1;
            if (k == 0) {
                step += 1;
                k = step;
                m += 1;
            }
        }
        @memset(self.hb2flag[0..0x40], 0);
        @memset(self.hb2flag[0x40..256], 0x08);
        self.dummy_see2 = .{ .shift = period_bits };
        return true;
    }

    fn createChild(self: *ModelPPM, parent_ctx: u32, p_stats: u32, first_state: State) u32 {
        const pc = self.sub.allocContext();
        if (pc != 0) {
            self.sub.setCtxNumStats(pc, 1);
            self.sub.writeState(SubAllocator.ctxOneStateOff(pc), first_state);
            self.sub.setCtxSuffix(pc, parent_ctx);
            var st = self.sub.readState(p_stats);
            st.successor = pc;
            self.sub.writeState(p_stats, st);
        }
        return pc;
    }

    fn rescale(self: *ModelPPM, ctx: u32) void {
        const old_ns: usize = self.sub.ctxNumStats(ctx);
        const stats = self.sub.ctxStats(ctx);

        var p = self.found_state;
        while (p != stats) : (p -= state_size) {
            self.sub.swapStates(p, p - state_size);
        }

        var first = self.sub.readState(stats);
        first.freq +%= 4;
        self.sub.writeState(stats, first);

        var summ_freq: u16 = self.sub.ctxSummFreq(ctx) +% 4;
        var esc_freq: i32 = @as(i32, summ_freq) - @as(i32, first.freq);
        const adder: u8 = if (self.order_fall != 0) 1 else 0;
        first.freq = (first.freq +% adder) >> 1;
        self.sub.writeState(stats, first);
        summ_freq = first.freq;

        var i: usize = old_ns - 1;
        p = stats;
        while (i > 0) : (i -= 1) {
            p += state_size;
            var cur = self.sub.readState(p);
            esc_freq -= cur.freq;
            cur.freq = (cur.freq +% adder) >> 1;
            self.sub.writeState(p, cur);
            summ_freq +%= cur.freq;

            if (cur.freq > self.sub.readState(p - state_size).freq) {
                var p1 = p;
                while (true) {
                    self.sub.writeState(p1, self.sub.readState(p1 - state_size));
                    p1 -= state_size;
                    if (p1 == stats or cur.freq <= self.sub.readState(p1 - state_size).freq) break;
                }
                self.sub.writeState(p1, cur);
            }
        }

        var num_stats: usize = old_ns;
        if (self.sub.readState(p).freq == 0) {
            var zero_cnt: usize = 0;
            while (true) {
                zero_cnt += 1;
                p -= state_size;
                if (self.sub.readState(p).freq != 0) break;
            }
            esc_freq += @intCast(zero_cnt);
            num_stats -= zero_cnt;
            self.sub.setCtxNumStats(ctx, @intCast(num_stats));
            if (num_stats == 1) {
                var tmp = self.sub.readState(stats);
                while (true) {
                    tmp.freq -= (tmp.freq >> 1);
                    esc_freq >>= 1;
                    if (esc_freq <= 1) break;
                }
                self.sub.freeUnits(stats, (old_ns + 1) >> 1);
                const one_off = SubAllocator.ctxOneStateOff(ctx);
                self.sub.writeState(one_off, tmp);
                self.found_state = one_off;
                return;
            }
        }

        esc_freq -= (esc_freq >> 1);
        summ_freq +%= @intCast(@as(u32, @bitCast(esc_freq)) & 0xffff);
        self.sub.setCtxSummFreq(ctx, summ_freq);

        const n0 = (old_ns + 1) >> 1;
        const n1_u = (num_stats + 1) >> 1;
        var final_stats = stats;
        if (n0 != n1_u) {
            final_stats = self.sub.shrinkUnits(stats, n0, n1_u);
            self.sub.setCtxStats(ctx, final_stats);
        }
        self.found_state = final_stats;
    }

    fn createSuccessors(self: *ModelPPM, skip: bool, p1_in: u32) u32 {
        var ps: [max_o]u32 = undefined;
        var pps: usize = 0;

        var pc = self.min_context;
        const found = self.sub.readState(self.found_state);
        const up_branch = found.successor;

        var do_loop = true;
        if (!skip) {
            ps[pps] = self.found_state;
            pps += 1;
            if (self.sub.ctxSuffix(pc) == 0) do_loop = false;
        }

        if (do_loop) {
            var use_p1 = (p1_in != 0);
            var p: u32 = p1_in;
            while (true) {
                if (use_p1) {
                    pc = self.sub.ctxSuffix(pc);
                    use_p1 = false;
                } else {
                    pc = self.sub.ctxSuffix(pc);
                    if (pc == 0) return 0;
                    if (self.sub.ctxNumStats(pc) != 1) {
                        p = self.sub.ctxStats(pc);
                        const p_end = p + @as(u32, self.sub.ctxNumStats(pc)) * state_size;
                        if (p <= self.sub.p_text or p_end > self.sub.heap_end + unit_size) return 0;
                        while (self.sub.readState(p).symbol != found.symbol) {
                            p += state_size;
                            if (p >= p_end) return 0;
                        }
                    } else {
                        p = SubAllocator.ctxOneStateOff(pc);
                    }
                }
                const st_p = self.sub.readState(p);
                if (st_p.successor != up_branch) {
                    pc = st_p.successor;
                    break;
                }
                if (pps >= max_o) return 0;
                ps[pps] = p;
                pps += 1;
                if (self.sub.ctxSuffix(pc) == 0) break;
            }
        }

        if (pps == 0) return pc;
        if (up_branch == 0 or up_branch > self.sub.heap_end) return 0;

        var up_state = State{
            .symbol = self.sub.heap[up_branch],
            .freq = 0,
            .successor = up_branch + 1,
        };

        if (self.sub.ctxNumStats(pc) != 1) {
            if (pc <= self.sub.p_text or pc > self.sub.heap_end) return 0;
            var p = self.sub.ctxStats(pc);
            const p_end = p + @as(u32, self.sub.ctxNumStats(pc)) * state_size;
            if (p <= self.sub.p_text or p_end > self.sub.heap_end + unit_size) return 0;
            while (self.sub.readState(p).symbol != up_state.symbol) {
                p += state_size;
                if (p >= p_end) return 0;
            }
            const cf: u32 = @as(u32, self.sub.readState(p).freq) - 1;
            const s0: u32 = @as(u32, self.sub.ctxSummFreq(pc)) - @as(u32, self.sub.ctxNumStats(pc)) - cf;
            const inc: u32 = if (2 * cf <= s0)
                (if (5 * cf > s0) @as(u32, 1) else 0)
            else if (s0 == 0)
                1
            else
                (2 * cf + 3 * s0 - 1) / (2 * s0);
            up_state.freq = @truncate(1 + inc);
        } else {
            up_state.freq = self.sub.readState(SubAllocator.ctxOneStateOff(pc)).freq;
        }

        while (pps > 0) {
            pps -= 1;
            pc = self.createChild(pc, ps[pps], up_state);
            if (pc == 0) return 0;
        }
        return pc;
    }

    fn updateModel(self: *ModelPPM) bool {
        var fs = self.sub.readState(self.found_state);
        var p: u32 = 0;

        const min_suffix = self.sub.ctxSuffix(self.min_context);
        if (fs.freq < max_freq / 4 and min_suffix != 0) {
            const pc = min_suffix;
            if (self.sub.ctxNumStats(pc) != 1) {
                p = self.sub.ctxStats(pc);
                if (self.sub.readState(p).symbol != fs.symbol) {
                    while (true) {
                        p += state_size;
                        if (self.sub.readState(p).symbol == fs.symbol) break;
                    }
                    if (self.sub.readState(p).freq >= self.sub.readState(p - state_size).freq) {
                        self.sub.swapStates(p, p - state_size);
                        p -= state_size;
                    }
                }
                var st_p = self.sub.readState(p);
                if (st_p.freq < max_freq - 9) {
                    st_p.freq += 2;
                    self.sub.writeState(p, st_p);
                    self.sub.setCtxSummFreq(pc, self.sub.ctxSummFreq(pc) +% 2);
                }
            } else {
                p = SubAllocator.ctxOneStateOff(pc);
                var st_p = self.sub.readState(p);
                if (st_p.freq < 32) {
                    st_p.freq += 1;
                    self.sub.writeState(p, st_p);
                }
            }
        }

        if (self.order_fall == 0) {
            const succ = self.createSuccessors(true, p);
            var fst = self.sub.readState(self.found_state);
            fst.successor = succ;
            self.sub.writeState(self.found_state, fst);
            self.min_context = succ;
            self.max_context = succ;
            if (succ == 0) {
                if (!self.restartModelRare()) return false;
                self.esc_count = 0;
            }
            return true;
        }

        self.sub.heap[self.sub.p_text] = fs.symbol;
        self.sub.p_text += 1;
        var successor: u32 = self.sub.p_text;
        if (self.sub.p_text >= self.sub.fake_units_start) {
            if (!self.restartModelRare()) return false;
            self.esc_count = 0;
            return true;
        }

        if (fs.successor != 0) {
            if (fs.successor <= self.sub.p_text) {
                fs.successor = self.createSuccessors(false, p);
                if (fs.successor == 0) {
                    if (!self.restartModelRare()) return false;
                    self.esc_count = 0;
                    return true;
                }
            }
            self.order_fall -= 1;
            if (self.order_fall == 0) {
                successor = fs.successor;
                if (self.max_context != self.min_context) self.sub.p_text -= 1;
            }
        } else {
            var fst = self.sub.readState(self.found_state);
            fst.successor = successor;
            self.sub.writeState(self.found_state, fst);
            fs.successor = self.min_context;
        }

        const ns: u32 = self.sub.ctxNumStats(self.min_context);
        const s0: u32 = @as(u32, self.sub.ctxSummFreq(self.min_context)) -% ns -% (@as(u32, fs.freq) -% 1);

        var pc = self.max_context;
        while (pc != self.min_context) : (pc = self.sub.ctxSuffix(pc)) {
            var ns1: u32 = self.sub.ctxNumStats(pc);
            if (ns1 != 1) {
                if ((ns1 & 1) == 0) {
                    const expanded = self.sub.expandUnits(self.sub.ctxStats(pc), ns1 >> 1);
                    if (expanded == 0) {
                        if (!self.restartModelRare()) return false;
                        self.esc_count = 0;
                        return true;
                    }
                    self.sub.setCtxStats(pc, expanded);
                }
                const sf_cur = self.sub.ctxSummFreq(pc);
                const inc1: u16 = if (2 * ns1 < ns) 1 else 0;
                const inc2: u16 = if (4 * ns1 <= ns and sf_cur <= 8 * ns1) 2 else 0;
                self.sub.setCtxSummFreq(pc, sf_cur +% inc1 +% inc2);
            } else {
                const new_stats = self.sub.allocUnits(1);
                if (new_stats == 0) {
                    if (!self.restartModelRare()) return false;
                    self.esc_count = 0;
                    return true;
                }
                var st0 = self.sub.readState(SubAllocator.ctxOneStateOff(pc));
                if (st0.freq < (max_freq / 4) - 1) {
                    st0.freq +%= st0.freq;
                } else {
                    st0.freq = max_freq - 4;
                }
                self.sub.writeState(new_stats, st0);
                self.sub.setCtxStats(pc, new_stats);
                const extra: u16 = if (ns > 3) 1 else 0;
                self.sub.setCtxSummFreq(pc, @as(u16, st0.freq) +% @as(u16, @intCast(self.init_esc)) +% extra);
            }

            const pc_sf: u32 = self.sub.ctxSummFreq(pc);
            var cf: u32 = 2 * @as(u32, fs.freq) * (pc_sf + 6);
            const sf: u32 = s0 +% pc_sf;
            if (cf < 6 * sf) {
                cf = 1 + @as(u32, if (cf > sf) 1 else 0) + @as(u32, if (cf >= 4 * sf) 1 else 0);
                self.sub.setCtxSummFreq(pc, @as(u16, @truncate(pc_sf)) +% 3);
            } else {
                cf = 4 +
                    @as(u32, if (cf >= 9 * sf) 1 else 0) +
                    @as(u32, if (cf >= 12 * sf) 1 else 0) +
                    @as(u32, if (cf >= 15 * sf) 1 else 0);
                self.sub.setCtxSummFreq(pc, @as(u16, @truncate(pc_sf)) +% @as(u16, @truncate(cf)));
            }

            const dst_off = self.sub.ctxStats(pc) + ns1 * state_size;
            self.sub.writeState(dst_off, .{
                .symbol = fs.symbol,
                .freq = @truncate(cf),
                .successor = successor,
            });
            ns1 += 1;
            self.sub.setCtxNumStats(pc, @intCast(ns1));
        }

        self.max_context = fs.successor;
        self.min_context = fs.successor;
        return true;
    }

    fn decodeBinSymbol(self: *ModelPPM, ctx: u32) bool {
        const rs_off = SubAllocator.ctxOneStateOff(ctx);
        var rs = self.sub.readState(rs_off);
        const found_sym = if (self.found_state != 0 and self.found_state <= self.sub.heap_end)
            self.sub.readState(self.found_state).symbol
        else
            0;
        self.hi_bits_flag = self.hb2flag[found_sym];

        const suffix = self.sub.ctxSuffix(ctx);
        if (suffix <= self.sub.p_text or suffix > self.sub.heap_end) return false;
        const suffix_ns = self.sub.ctxNumStats(suffix);
        if (suffix_ns == 0 or suffix_ns > 256) return false;
        const col: usize = @as(usize, self.prev_success) +
            @as(usize, self.ns2bsindx[suffix_ns - 1]) +
            @as(usize, self.hi_bits_flag) +
            2 * @as(usize, self.hb2flag[rs.symbol]) +
            @as(usize, @intCast((@as(u32, @bitCast(self.run_length)) >> 26) & 0x20));
        const row: usize = @as(usize, rs.freq) -| 1;
        if (row >= 128 or col >= 64) return false;
        const bs_ptr = &self.bin_summ[row][col];
        const bs = bs_ptr.*;
        const mean: u16 = @intCast((@as(u32, bs) + (1 << (period_bits - 2))) >> period_bits);

        if (self.coder.getCurrentShiftCount(tot_bits) < bs) {
            self.found_state = rs_off;
            if (rs.freq < 128) {
                rs.freq += 1;
                self.sub.writeState(rs_off, rs);
            }
            self.coder.low_count = 0;
            self.coder.high_count = bs;
            bs_ptr.* = bs +% interval -% mean;
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            self.coder.low_count = bs;
            const new_bs = bs -% mean;
            bs_ptr.* = new_bs;
            self.coder.high_count = bin_scale;
            self.init_esc = exp_escape[new_bs >> 10];
            self.num_masked = 1;
            self.char_mask[rs.symbol] = self.esc_count;
            self.prev_success = 0;
            self.found_state = 0;
        }
        return true;
    }

    fn update1(self: *ModelPPM, ctx: u32, p_in: u32) void {
        var p = p_in;
        self.found_state = p;
        var st = self.sub.readState(p);
        st.freq +%= 4;
        self.sub.writeState(p, st);
        self.sub.setCtxSummFreq(ctx, self.sub.ctxSummFreq(ctx) +% 4);

        if (st.freq > self.sub.readState(p - state_size).freq) {
            self.sub.swapStates(p, p - state_size);
            p -= state_size;
            self.found_state = p;
            if (st.freq > max_freq) {
                self.rescale(ctx);
            }
        }
    }

    fn decodeSymbol1(self: *ModelPPM, ctx: u32) bool {
        const num_stats = self.sub.ctxNumStats(ctx);
        if (num_stats < 2 or num_stats > 256) return false;
        self.coder.scale = self.sub.ctxSummFreq(ctx);
        var p = self.sub.ctxStats(ctx);
        if (p + @as(u32, num_stats) * state_size > self.sub.heap_end + unit_size) return false;
        const count = self.coder.getCurrentCount();
        if (count >= self.coder.scale) return false;

        var st = self.sub.readState(p);
        var hi_cnt: u32 = st.freq;
        if (count < hi_cnt) {
            self.coder.high_count = hi_cnt;
            self.prev_success = if (2 * hi_cnt > self.coder.scale) 1 else 0;
            self.run_length += self.prev_success;
            self.found_state = p;
            hi_cnt += 4;
            st.freq = @truncate(hi_cnt);
            self.sub.writeState(p, st);
            self.sub.setCtxSummFreq(ctx, self.sub.ctxSummFreq(ctx) +% 4);
            if (hi_cnt > max_freq) self.rescale(ctx);
            self.coder.low_count = 0;
            return true;
        } else if (self.found_state == 0) {
            return false;
        }

        self.prev_success = 0;
        var i: usize = num_stats - 1;
        while (true) {
            p += state_size;
            st = self.sub.readState(p);
            hi_cnt += st.freq;
            if (hi_cnt > count) break;
            i -= 1;
            if (i == 0) {
                self.hi_bits_flag = self.hb2flag[self.sub.readState(self.found_state).symbol];
                self.coder.low_count = hi_cnt;
                self.char_mask[st.symbol] = self.esc_count;
                self.num_masked = num_stats;
                var rem: usize = num_stats - 1;
                self.found_state = 0;
                while (rem > 0) : (rem -= 1) {
                    p -= state_size;
                    self.char_mask[self.sub.readState(p).symbol] = self.esc_count;
                }
                self.coder.high_count = self.coder.scale;
                return true;
            }
        }
        self.coder.high_count = hi_cnt;
        self.coder.low_count = hi_cnt - st.freq;
        self.update1(ctx, p);
        return true;
    }

    fn update2(self: *ModelPPM, ctx: u32, p: u32) void {
        self.found_state = p;
        var st = self.sub.readState(p);
        st.freq +%= 4;
        self.sub.writeState(p, st);
        self.sub.setCtxSummFreq(ctx, self.sub.ctxSummFreq(ctx) +% 4);
        if (st.freq > max_freq) self.rescale(ctx);
        self.esc_count +%= 1;
        self.run_length = self.init_rl;
    }

    fn makeEscFreq2(self: *ModelPPM, ctx: u32, diff: usize) *See2Context {
        const num_stats = self.sub.ctxNumStats(ctx);
        if (num_stats != 256) {
            const suffix_ns = self.sub.ctxNumStats(self.sub.ctxSuffix(ctx));
            const row = self.ns2indx[diff - 1];
            const col: usize = @as(usize, if (diff < @as(usize, suffix_ns) -| @as(usize, num_stats)) 1 else 0) +
                2 * @as(usize, if (self.sub.ctxSummFreq(ctx) < 11 * num_stats) 1 else 0) +
                4 * @as(usize, if (self.num_masked > @as(i32, @intCast(diff))) 1 else 0) +
                @as(usize, self.hi_bits_flag);
            const psee = &self.see2_cont[row][col];
            self.coder.scale = psee.getMean();
            return psee;
        } else {
            self.coder.scale = 1;
            return &self.dummy_see2;
        }
    }

    fn decodeSymbol2(self: *ModelPPM, ctx: u32) bool {
        const num_stats: i32 = self.sub.ctxNumStats(ctx);
        if (self.num_masked >= num_stats) return false;
        const diff: usize = @intCast(num_stats - self.num_masked);
        const psee = self.makeEscFreq2(ctx, diff);

        var ps: [256]u32 = undefined;
        var pps: usize = 0;
        const stats_base = self.sub.ctxStats(ctx);
        const stats_end = stats_base + @as(u32, @intCast(num_stats)) * state_size;
        var p = stats_base;
        var hi_cnt: u32 = 0;

        var rem = diff;
        while (rem > 0) : (rem -= 1) {
            while (true) {
                if (p >= stats_end) return false;
                if (self.char_mask[self.sub.readState(p).symbol] != self.esc_count) break;
                p += state_size;
            }
            hi_cnt += self.sub.readState(p).freq;
            if (pps >= 256) return false;
            ps[pps] = p;
            pps += 1;
            p += state_size;
        }

        self.coder.scale += hi_cnt;
        const count = self.coder.getCurrentCount();
        if (count >= self.coder.scale) return false;

        if (count < hi_cnt) {
            var idx: usize = 0;
            var acc: u32 = 0;
            while (true) {
                if (idx >= pps) return false;
                const st = self.sub.readState(ps[idx]);
                acc += st.freq;
                if (acc > count) {
                    self.coder.high_count = acc;
                    self.coder.low_count = acc - st.freq;
                    psee.update();
                    self.update2(ctx, ps[idx]);
                    break;
                }
                idx += 1;
            }
        } else {
            self.coder.low_count = hi_cnt;
            self.coder.high_count = self.coder.scale;
            for (ps[0..pps]) |sp| {
                self.char_mask[self.sub.readState(sp).symbol] = self.esc_count;
            }
            psee.summ +%= @truncate(self.coder.scale);
            self.num_masked = num_stats;
        }
        return true;
    }
};

const TestByteReader = struct {
    data: []const u8,
    pos: usize = 0,

    fn getCharFn(ctx: *anyopaque) u8 {
        const self: *TestByteReader = @ptrCast(@alignCast(ctx));
        if (self.pos >= self.data.len) return 0;
        const b = self.data[self.pos];
        self.pos += 1;
        return b;
    }

    fn reader(self: *TestByteReader) ByteReader {
        return .{ .ctx = self, .getCharFn = getCharFn };
    }
};

test "SubAllocator alloc, expand, shrink, free, and glueFreeBlocks" {
    var sa = SubAllocator.init(testing.allocator);
    defer sa.stop();
    try sa.start(1, 1);
    sa.initSubAllocator();

    const c1 = sa.allocContext();
    try testing.expect(c1 >= heap_base and c1 <= sa.heap_end);
    const u1_off = sa.allocUnits(2);
    try testing.expect(u1_off >= heap_base and u1_off <= sa.heap_end);
    const u2_off = sa.expandUnits(u1_off, 2);
    try testing.expect(u2_off != 0);
    const u3_off = sa.shrinkUnits(u2_off, 3, 1);
    try testing.expect(u3_off != 0);
    sa.freeUnits(u3_off, 1);
    sa.glueFreeBlocks();
}

test "ModelPPM decodeInit, decodeChar, and clean recovery on zero/corrupt stream" {
    var ppm = ModelPPM.init(testing.allocator);
    defer ppm.deinit();

    // Header: reset=0x20 | order=3 (order 4), max_mb=0 (1 MiB), followed by 4 initial range-coder bytes = 0
    const stream = [_]u8{ 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var tbr = TestByteReader{ .data = &stream };
    var esc: u8 = 2;
    const ok = try ppm.decodeInit(tbr.reader(), &esc);
    try testing.expect(ok);
    try testing.expectEqual(@as(u8, 2), esc);

    // First decoded symbol with code=0 in uniform order-0 root context is symbol 0
    const sym0 = ppm.decodeChar(tbr.reader());
    try testing.expectEqual(@as(i16, 0), sym0);

    // CleanUp resets safely
    ppm.cleanUp();
    try testing.expectEqual(@as(i16, -1), ppm.decodeChar(tbr.reader()));
}
