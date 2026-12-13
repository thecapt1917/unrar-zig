//! RAR 5.0 (AES-256-CBC + PBKDF2-HMAC-SHA256) and RAR 3.0 (AES-128-CBC + SHA-1
//! `rar29` KDF) decryption and key derivation (`crypt5.cpp`, `crypt3.cpp`, `sha1.cpp`).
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
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;
const AesDecryptCtx = std.crypto.core.aes.AesDecryptCtx;

pub const block_size: usize = 16;
pub const block_mask: usize = block_size - 1;
pub const salt50_len: usize = 16;
pub const salt30_len: usize = 8;
pub const iv_len: usize = 16;
pub const psw_check_len: usize = 8;
pub const psw_check_csum_len: usize = 4;
pub const crypt5_kdf_lg2_max: u8 = 24;
pub const crypt5_version: u64 = 0;
pub const max_password_rar: usize = 127; // MAXPASSWORD_RAR (128) - 1 trailing NUL
pub const rar3_default_rounds: u32 = 0x40000;

pub const CryptoError = error{
    UnsupportedCryptVersion,
    KdfIterationsTooHigh,
    InvalidUtf8Password,
    UnalignedCiphertext,
    MissingPassword,
    BadPassword,
};

pub const Rar5Derived = struct {
    key: [32]u8,
    hash_key: [32]u8,
    psw_check: [psw_check_len]u8,
    psw_check_csum: [psw_check_csum_len]u8,

    pub fn wipe(self: *Rar5Derived) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.hash_key);
        std.crypto.secureZero(u8, &self.psw_check);
        std.crypto.secureZero(u8, &self.psw_check_csum);
    }
};

pub const Rar3Derived = struct {
    key: [16]u8,
    iv: [16]u8,

    pub fn wipe(self: *Rar3Derived) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
    }
};

/// Single-pass RAR 5.0 PBKDF2-HMAC-SHA256 computing `key` at `iterations`,
/// `hash_key` at `iterations + 16`, and `psw_check_value` at `iterations + 32`
/// (`crypt5.cpp:85-128`).
pub fn pbkdf2Rar5Raw(
    password: []const u8,
    salt: []const u8,
    iterations: u32,
    out_key: *[32]u8,
    out_v1: *[32]u8,
    out_v2: *[32]u8,
) void {
    std.debug.assert(iterations >= 1);
    const base_hmac = HmacSha256.init(password);

    var u_prev: [32]u8 = undefined;
    {
        var first = base_hmac;
        const capped_salt = salt[0..@min(salt.len, 64)];
        first.update(capped_salt);
        first.update(&.{ 0, 0, 0, 1 });
        first.final(&u_prev);
    }

    var fn_acc: [32]u8 = u_prev;
    const counts = [3]u32{ iterations - 1, 16, 16 };
    const outs = [3]*[32]u8{ out_key, out_v1, out_v2 };

    var u_next: [32]u8 = undefined;
    for (counts, outs) |step_count, dest| {
        var j: u32 = 0;
        while (j < step_count) : (j += 1) {
            var mac = base_hmac;
            mac.update(&u_prev);
            mac.final(&u_next);
            u_prev = u_next;
            for (&fn_acc, u_prev) |*acc_b, u_b| {
                acc_b.* ^= u_b;
            }
        }
        dest.* = fn_acc;
    }

    std.crypto.secureZero(u8, &u_prev);
    std.crypto.secureZero(u8, &u_next);
    std.crypto.secureZero(u8, &fn_acc);
}

/// Derives RAR 5.0 AES-256 key, MAC hash key, 8-byte XOR-folded `PswCheck`,
/// and 4-byte SHA-256 checksum of `PswCheck` (`crypt5.cpp:131-190`).
pub fn deriveRar5Key(
    password_utf8: []const u8,
    salt: *const [salt50_len]u8,
    lg2_count: u8,
) CryptoError!Rar5Derived {
    if (lg2_count > crypt5_kdf_lg2_max) return error.KdfIterationsTooHigh;

    const truncated_pwd = truncatePasswordUtf8(password_utf8);
    const iterations: u32 = @as(u32, 1) << @intCast(lg2_count);

    var res: Rar5Derived = .{
        .key = undefined,
        .hash_key = undefined,
        .psw_check = @splat(0),
        .psw_check_csum = undefined,
    };
    var psw_check_val: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &psw_check_val);

    pbkdf2Rar5Raw(truncated_pwd, salt, iterations, &res.key, &res.hash_key, &psw_check_val);

    for (psw_check_val, 0..) |b, i| {
        res.psw_check[i % psw_check_len] ^= b;
    }

    var digest: [32]u8 = undefined;
    Sha256.hash(&res.psw_check, &digest, .{});
    @memcpy(&res.psw_check_csum, digest[0..psw_check_csum_len]);

    return res;
}

/// Validates the 4-byte SHA-256 integrity tag of an 8-byte RAR5 `PswCheck` field.
pub fn verifyPswCheckCsum(
    psw_check: *const [psw_check_len]u8,
    csum: *const [psw_check_csum_len]u8,
) bool {
    var digest: [32]u8 = undefined;
    Sha256.hash(psw_check, &digest, .{});
    return std.mem.eql(u8, digest[0..psw_check_csum_len], csum);
}

/// Converts a plain RAR5 file CRC32 into its password-MAC'd CRC32 (`ConvertHashToMAC`, `crypt5.cpp:195-205`).
pub fn convertCrc32ToMac(crc32: u32, hash_key: *const [32]u8) u32 {
    var raw_crc: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw_crc, crc32, .little);
    var digest: [32]u8 = undefined;
    HmacSha256.create(&digest, &raw_crc, hash_key);

    var mac_crc: u32 = 0;
    for (digest, 0..) |b, i| {
        const shift: u5 = @intCast((i & 3) * 8);
        mac_crc ^= @as(u32, b) << shift;
    }
    return mac_crc;
}

/// Converts a plain RAR5 file BLAKE2sp digest into its password-MAC'd digest (`ConvertHashToMAC`, `crypt5.cpp:206-211`).
pub fn convertBlake2ToMac(digest_in: *const [32]u8, hash_key: *const [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, digest_in, hash_key);
    return out;
}

/// Truncates a UTF-8 password to at most `max_password_rar` (127) Unicode codepoints
/// (`crypt.cpp:64`) without splitting a multi-byte UTF-8 sequence.
fn truncatePasswordUtf8(pwd: []const u8) []const u8 {
    var count: usize = 0;
    var idx: usize = 0;
    while (idx < pwd.len and count < max_password_rar) {
        const seq_len = std.unicode.utf8ByteSequenceLength(pwd[idx]) catch return pwd[0..@min(pwd.len, max_password_rar)];
        if (idx + seq_len > pwd.len) break;
        idx += seq_len;
        count += 1;
    }
    return pwd[0..idx];
}

/// Custom SHA-1 context reproducing `sha1.cpp`, including the historical RAR 2.9
/// `sha1_process_rar29` quirk where full 64-byte unbuffered input blocks have the
/// expanded `workspace[0..16]` written back in little-endian to `data` (`sha1.cpp:146-168`).
const RarSha1 = struct {
    state: [5]u32 = .{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 },
    count: u64 = 0,
    buffer: [64]u8 = @splat(0),

    fn transform(state: *[5]u32, block: *const [64]u8) [16]u32 {
        var w: [16]u32 = undefined;
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            w[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .big);
        }

        var a = state[0];
        var b = state[1];
        var c = state[2];
        var d = state[3];
        var e = state[4];

        var r: usize = 0;
        while (r < 80) : (r += 1) {
            if (r >= 16) {
                w[r & 15] = std.math.rotl(
                    u32,
                    w[(r + 13) & 15] ^ w[(r + 8) & 15] ^ w[(r + 2) & 15] ^ w[r & 15],
                    1,
                );
            }
            const f_k: u32 = if (r < 20)
                (((b & (c ^ d)) ^ d) +% 0x5A827999)
            else if (r < 40)
                ((b ^ c ^ d) +% 0x6ED9EBA1)
            else if (r < 60)
                ((((b | c) & d) | (b & c)) +% 0x8F1BBCDC)
            else
                ((b ^ c ^ d) +% 0xCA62C1D6);

            const temp = std.math.rotl(u32, a, 5) +% f_k +% e +% w[r & 15];
            e = d;
            d = c;
            c = std.math.rotl(u32, b, 30);
            b = a;
            a = temp;
        }

        state[0] +%= a;
        state[1] +%= b;
        state[2] +%= c;
        state[3] +%= d;
        state[4] +%= e;
        return w;
    }

    fn process(self: *RarSha1, data: []const u8) void {
        var j: usize = @intCast(self.count & 63);
        self.count += data.len;
        var i: usize = 0;

        if (j + data.len > 63) {
            i = 64 - j;
            @memcpy(self.buffer[j..64], data[0..i]);
            _ = transform(&self.state, &self.buffer);
            while (i + 63 < data.len) : (i += 64) {
                _ = transform(&self.state, data[i..][0..64]);
            }
            j = 0;
        }
        if (data.len > i) {
            const rem = data.len - i;
            @memcpy(self.buffer[j .. j + rem], data[i..]);
        }
    }

    fn processRar29(self: *RarSha1, data: []u8) void {
        var j: usize = @intCast(self.count & 63);
        self.count += data.len;
        var i: usize = 0;

        if (j + data.len > 63) {
            i = 64 - j;
            @memcpy(self.buffer[j..64], data[0..i]);
            _ = transform(&self.state, &self.buffer);
            while (i + 63 < data.len) : (i += 64) {
                const ws = transform(&self.state, data[i..][0..64]);
                var k: usize = 0;
                while (k < 16) : (k += 1) {
                    std.mem.writeInt(u32, data[i + k * 4 ..][0..4], ws[k], .little);
                }
            }
            j = 0;
        }
        if (data.len > i) {
            const rem = data.len - i;
            @memcpy(self.buffer[j .. j + rem], data[i..]);
        }
    }

    fn doneWords(self: *RarSha1) [5]u32 {
        const bit_len: u64 = self.count * 8;
        var pos: usize = @intCast(self.count & 0x3f);
        self.buffer[pos] = 0x80;
        pos += 1;

        if (pos != 56) {
            if (pos > 56) {
                @memset(self.buffer[pos..64], 0);
                pos = 0;
            }
            if (pos == 0) {
                _ = transform(&self.state, &self.buffer);
            }
            @memset(self.buffer[pos..56], 0);
        }

        std.mem.writeInt(u64, self.buffer[56..64], bit_len, .big);
        _ = transform(&self.state, &self.buffer);
        const out = self.state;
        self.* = .{};
        return out;
    }
};

/// Derives RAR 3.0 AES-128 key and IV from a UTF-8 password and optional 8-byte salt
/// (`crypt3.cpp:18-65`). Pass `rar3_default_rounds` (`0x40000`) for real archives.
pub fn deriveRar3KeyWithRounds(
    password_utf8: []const u8,
    salt: ?*const [salt30_len]u8,
    rounds: u32,
) CryptoError!Rar3Derived {
    std.debug.assert(rounds >= 16 and (rounds % 16) == 0);

    var utf16_units: [max_password_rar]u16 = @splat(0);
    defer std.crypto.secureZero(u16, &utf16_units);

    const view = std.unicode.Utf8View.init(password_utf8) catch return error.InvalidUtf8Password;
    var it = view.iterator();
    var unit_len: usize = 0;
    while (it.nextCodepoint()) |cp| {
        if (cp <= 0xffff) {
            if (unit_len >= max_password_rar) break;
            utf16_units[unit_len] = @intCast(cp);
            unit_len += 1;
        } else {
            if (unit_len + 2 > max_password_rar) break;
            const hi: u16 = @intCast(0xd800 + ((cp - 0x10000) >> 10));
            const lo: u16 = @intCast(0xdc00 + ((cp - 0x10000) & 0x3ff));
            utf16_units[unit_len] = hi;
            utf16_units[unit_len + 1] = lo;
            unit_len += 2;
        }
    }

    var raw_psw: [2 * max_password_rar + salt30_len]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &raw_psw);

    var raw_len: usize = unit_len * 2;
    var u_idx: usize = 0;
    while (u_idx < unit_len) : (u_idx += 1) {
        std.mem.writeInt(u16, raw_psw[u_idx * 2 ..][0..2], utf16_units[u_idx], .little);
    }
    if (salt) |s| {
        @memcpy(raw_psw[raw_len .. raw_len + salt30_len], s);
        raw_len += salt30_len;
    }

    var sha = RarSha1{};
    var iv: [16]u8 = @splat(0);
    const iv_step: u32 = rounds / 16;

    var round: u32 = 0;
    while (round < rounds) : (round += 1) {
        sha.processRar29(raw_psw[0..raw_len]);
        const psw_num = [3]u8{
            @truncate(round),
            @truncate(round >> 8),
            @truncate(round >> 16),
        };
        sha.process(&psw_num);

        if ((round % iv_step) == 0) {
            var tmp = sha;
            const digest = tmp.doneWords();
            iv[round / iv_step] = @truncate(digest[4]);
        }
    }

    const final_digest = sha.doneWords();
    var key: [16]u8 = undefined;
    var word_i: usize = 0;
    while (word_i < 4) : (word_i += 1) {
        std.mem.writeInt(u32, key[word_i * 4 ..][0..4], final_digest[word_i], .little);
    }

    return .{ .key = key, .iv = iv };
}

pub fn deriveRar3Key(
    password_utf8: []const u8,
    salt: ?*const [salt30_len]u8,
) CryptoError!Rar3Derived {
    return deriveRar3KeyWithRounds(password_utf8, salt, rar3_default_rounds);
}

/// Stateful AES-128-CBC / AES-256-CBC decryptor (no PKCS#7 unpadding — RAR aligns
/// headers and packed streams directly to 16-byte boundaries and tracks exact byte lengths).
pub const AesCbcDecryptor = struct {
    cipher: union(enum) {
        aes128: AesDecryptCtx(Aes128),
        aes256: AesDecryptCtx(Aes256),
    },
    prev_block: [block_size]u8,

    pub fn initAes128(key: [16]u8, iv: [16]u8) AesCbcDecryptor {
        return .{
            .cipher = .{ .aes128 = Aes128.initDec(key) },
            .prev_block = iv,
        };
    }

    pub fn initAes256(key: [32]u8, iv: [16]u8) AesCbcDecryptor {
        return .{
            .cipher = .{ .aes256 = Aes256.initDec(key) },
            .prev_block = iv,
        };
    }

    /// Decrypts `buf` in-place. `buf.len` must be a multiple of 16 (`block_size`).
    pub fn decryptInPlace(self: *AesCbcDecryptor, buf: []u8) CryptoError!void {
        if ((buf.len & block_mask) != 0) return error.UnalignedCiphertext;

        var offset: usize = 0;
        while (offset < buf.len) : (offset += block_size) {
            var ct_copy: [block_size]u8 = undefined;
            @memcpy(&ct_copy, buf[offset..][0..block_size]);

            var plain: [block_size]u8 = undefined;
            switch (self.cipher) {
                .aes128 => |ctx| ctx.decrypt(&plain, &ct_copy),
                .aes256 => |ctx| ctx.decrypt(&plain, &ct_copy),
            }

            for (&plain, self.prev_block) |*p, iv_b| {
                p.* ^= iv_b;
            }
            @memcpy(buf[offset..][0..block_size], &plain);
            self.prev_block = ct_copy;
        }
    }
};

const crc32_table: [256]u32 = blk: {
    @setEvalBranchQuota(4000);
    var tbl: [256]u32 = undefined;
    var i: u32 = 0;
    while (i < 256) : (i += 1) {
        var c: u32 = i;
        var bit: usize = 0;
        while (bit < 8) : (bit += 1) {
            c = if ((c & 1) != 0) (c >> 1) ^ 0xedb8_8320 else (c >> 1);
        }
        tbl[i] = c;
    }
    break :blk tbl;
};

const init_subst_table20 = [256]u8{
    215, 19,  149, 35,  73,  197, 192, 205, 249, 28,  16,  119, 48,  221, 2,   42,
    232, 1,   177, 233, 14,  88,  219, 25,  223, 195, 244, 90,  87,  239, 153, 137,
    255, 199, 147, 70,  92,  66,  246, 13,  216, 40,  62,  29,  217, 230, 86,  6,
    71,  24,  171, 196, 101, 113, 218, 123, 93,  91,  163, 178, 202, 67,  44,  235,
    107, 250, 75,  234, 49,  167, 125, 211, 83,  114, 157, 144, 32,  193, 143, 36,
    158, 124, 247, 187, 89,  214, 141, 47,  121, 228, 61,  130, 213, 194, 174, 251,
    97,  110, 54,  229, 115, 57,  152, 94,  105, 243, 212, 55,  209, 245, 63,  11,
    164, 200, 31,  156, 81,  176, 227, 21,  76,  99,  139, 188, 127, 17,  248, 51,
    207, 120, 189, 210, 8,   226, 41,  72,  183, 203, 135, 165, 166, 60,  98,  7,
    122, 38,  155, 170, 69,  172, 252, 238, 39,  134, 59,  128, 236, 27,  240, 80,
    131, 3,   85,  206, 145, 79,  154, 142, 159, 220, 201, 133, 74,  64,  20,  129,
    224, 185, 138, 103, 173, 182, 43,  34,  254, 82,  198, 151, 231, 180, 58,  10,
    118, 26,  102, 12,  50,  132, 22,  191, 136, 111, 162, 179, 45,  4,   148, 108,
    161, 56,  78,  126, 242, 222, 15,  175, 146, 23,  33,  241, 181, 190, 77,  225,
    0,   46,  169, 186, 68,  95,  237, 65,  53,  208, 253, 168, 9,   18,  100, 52,
    116, 184, 160, 96,  109, 37,  30,  106, 140, 104, 150, 5,   204, 117, 112, 84,
};

/// RAR 2.0 / 2.6 stateful 16-byte block cipher (`crypt2.cpp`).
pub const Crypt20 = struct {
    subst_table: [256]u8,
    key: [4]u32,

    pub fn init(password: []const u8) Crypt20 {
        var self = Crypt20{
            .subst_table = init_subst_table20,
            .key = .{ 0xD3A3_B879, 0x3F6D_12F7, 0x7515_A235, 0xA4E7_F123 },
        };

        var psw: [max_password_rar + 16]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &psw);
        const psw_len = @min(password.len, max_password_rar);
        @memcpy(psw[0..psw_len], password[0..psw_len]);

        var j: usize = 0;
        while (j < 256) : (j += 1) {
            var i: usize = 0;
            while (i < psw_len) : (i += 2) {
                var n1: usize = @as(u8, @truncate(crc32_table[(psw[i] -% @as(u8, @truncate(j))) & 0xff]));
                const n2: usize = @as(u8, @truncate(crc32_table[(psw[i + 1] +% @as(u8, @truncate(j))) & 0xff]));
                var k: usize = 1;
                while (n1 != n2) : ({
                    n1 = (n1 + 1) & 0xff;
                    k += 1;
                }) {
                    const idx2 = (n1 + i + k) & 0xff;
                    const tmp = self.subst_table[n1];
                    self.subst_table[n1] = self.subst_table[idx2];
                    self.subst_table[idx2] = tmp;
                }
            }
        }

        var off: usize = 0;
        while (off < psw_len) : (off += block_size) {
            self.encryptBlock(psw[off..][0..block_size]);
        }
        return self;
    }

    inline fn substLong(self: *const Crypt20, t: u32) u32 {
        return @as(u32, self.subst_table[t & 0xff]) |
            (@as(u32, self.subst_table[(t >> 8) & 0xff]) << 8) |
            (@as(u32, self.subst_table[(t >> 16) & 0xff]) << 16) |
            (@as(u32, self.subst_table[(t >> 24) & 0xff]) << 24);
    }

    inline fn updateKeys(self: *Crypt20, buf: *const [block_size]u8) void {
        var i: usize = 0;
        while (i < block_size) : (i += 4) {
            self.key[0] ^= crc32_table[buf[i]];
            self.key[1] ^= crc32_table[buf[i + 1]];
            self.key[2] ^= crc32_table[buf[i + 2]];
            self.key[3] ^= crc32_table[buf[i + 3]];
        }
    }

    pub fn encryptBlock(self: *Crypt20, buf: *[block_size]u8) void {
        var a = std.mem.readInt(u32, buf[0..4], .little) ^ self.key[0];
        var b = std.mem.readInt(u32, buf[4..8], .little) ^ self.key[1];
        var c = std.mem.readInt(u32, buf[8..12], .little) ^ self.key[2];
        var d = std.mem.readInt(u32, buf[12..16], .little) ^ self.key[3];

        var round: usize = 0;
        while (round < 32) : (round += 1) {
            const t1 = (c +% std.math.rotl(u32, d, 11)) ^ self.key[round & 3];
            const ta = a ^ self.substLong(t1);
            const t2 = (d ^ std.math.rotl(u32, c, 17)) +% self.key[round & 3];
            const tb = b ^ self.substLong(t2);
            a = c;
            b = d;
            c = ta;
            d = tb;
        }

        std.mem.writeInt(u32, buf[0..4], c ^ self.key[0], .little);
        std.mem.writeInt(u32, buf[4..8], d ^ self.key[1], .little);
        std.mem.writeInt(u32, buf[8..12], a ^ self.key[2], .little);
        std.mem.writeInt(u32, buf[12..16], b ^ self.key[3], .little);
        self.updateKeys(buf);
    }

    pub fn decryptBlock(self: *Crypt20, buf: *[block_size]u8) void {
        const in_copy = buf.*;
        var a = std.mem.readInt(u32, buf[0..4], .little) ^ self.key[0];
        var b = std.mem.readInt(u32, buf[4..8], .little) ^ self.key[1];
        var c = std.mem.readInt(u32, buf[8..12], .little) ^ self.key[2];
        var d = std.mem.readInt(u32, buf[12..16], .little) ^ self.key[3];

        var round: usize = 32;
        while (round > 0) {
            round -= 1;
            const t1 = (c +% std.math.rotl(u32, d, 11)) ^ self.key[round & 3];
            const ta = a ^ self.substLong(t1);
            const t2 = (d ^ std.math.rotl(u32, c, 17)) +% self.key[round & 3];
            const tb = b ^ self.substLong(t2);
            a = c;
            b = d;
            c = ta;
            d = tb;
        }

        std.mem.writeInt(u32, buf[0..4], c ^ self.key[0], .little);
        std.mem.writeInt(u32, buf[4..8], d ^ self.key[1], .little);
        std.mem.writeInt(u32, buf[8..12], a ^ self.key[2], .little);
        std.mem.writeInt(u32, buf[12..16], b ^ self.key[3], .little);
        self.updateKeys(&in_copy);
    }

    pub fn decryptInPlace(self: *Crypt20, buf: []u8) CryptoError!void {
        if ((buf.len & block_mask) != 0) return error.UnalignedCiphertext;
        var off: usize = 0;
        while (off < buf.len) : (off += block_size) {
            self.decryptBlock(buf[off..][0..block_size]);
        }
    }
};

/// Small 4-entry KDF5 cache matching `CryptData::KDF5Cache` (`crypt.hpp:26-46`, `88`)
/// so multi-header `-hp` and multi-file RAR5 archives don't repeat 32,768 PBKDF2 rounds
/// when consecutive entries share `(password, salt, lg2_count)`.
pub const Kdf5Cache = struct {
    const Slot = struct {
        valid: bool = false,
        pwd_hash: [32]u8 = @splat(0),
        salt: [salt50_len]u8 = @splat(0),
        lg2_count: u8 = 0,
        derived: Rar5Derived = .{
            .key = @splat(0),
            .hash_key = @splat(0),
            .psw_check = @splat(0),
            .psw_check_csum = @splat(0),
        },
    };

    slots: [4]Slot = .{ .{}, .{}, .{}, .{} },
    next_idx: usize = 0,

    pub fn deinit(self: *Kdf5Cache) void {
        for (&self.slots) |*slot| {
            slot.derived.wipe();
            std.crypto.secureZero(u8, &slot.pwd_hash);
            slot.valid = false;
        }
    }

    pub fn derive(
        self: *Kdf5Cache,
        password_utf8: []const u8,
        salt: *const [salt50_len]u8,
        lg2_count: u8,
    ) CryptoError!Rar5Derived {
        var pwd_hash: [32]u8 = undefined;
        Sha256.hash(password_utf8, &pwd_hash, .{});
        defer std.crypto.secureZero(u8, &pwd_hash);

        for (self.slots) |slot| {
            if (slot.valid and
                slot.lg2_count == lg2_count and
                std.mem.eql(u8, &slot.salt, salt) and
                std.crypto.timing_safe.eql([32]u8, slot.pwd_hash, pwd_hash))
            {
                return slot.derived;
            }
        }

        const derived = try deriveRar5Key(password_utf8, salt, lg2_count);
        const idx = self.next_idx & 3;
        self.slots[idx].derived.wipe();
        self.slots[idx] = .{
            .valid = true,
            .pwd_hash = pwd_hash,
            .salt = salt.*,
            .lg2_count = lg2_count,
            .derived = derived,
        };
        self.next_idx = (idx + 1) & 3;
        return derived;
    }
};

fn expectHex(comptime len: usize, expected_hex: *const [len * 2]u8, actual: *const [len]u8) !void {
    var expected: [len]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, expected_hex);
    try testing.expectEqualSlices(u8, &expected, actual);
}

test "RAR5 PBKDF2-HMAC-SHA256 matches crypt5.cpp built-in vectors" {
    var key: [32]u8 = undefined;
    var v1: [32]u8 = undefined;
    var v2: [32]u8 = undefined;

    pbkdf2Rar5Raw("password", "salt", 1, &key, &v1, &v2);
    try expectHex(32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", &key);

    pbkdf2Rar5Raw("password", "salt", 4096, &key, &v1, &v2);
    try expectHex(32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a", &key);
}

test "RAR5 deriveRar5Key, PswCheck, csum, MAC conversion, and Kdf5Cache" {
    const salt = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    var cache = Kdf5Cache{};
    defer cache.deinit();

    const d = try cache.derive("zig-unrar", &salt, 6);
    try expectHex(32, "74f33b26503d63dca110c6a240352bc0b63feb84d58a753e703bbb70ac12d924", &d.key);
    try expectHex(32, "40687af7945a84f168fe10ea8d6260bdf7226f41333e85318c29c8b1429de363", &d.hash_key);
    try expectHex(8, "3cd1d5131c56c59d", &d.psw_check);
    try expectHex(4, "9ad813b0", &d.psw_check_csum);
    try testing.expect(verifyPswCheckCsum(&d.psw_check, &d.psw_check_csum));

    // Cached lookup returns identical key
    const d2 = try cache.derive("zig-unrar", &salt, 6);
    try testing.expectEqualSlices(u8, &d.key, &d2.key);

    // ConvertHashToMAC for CRC32("abc") and BLAKE2sp("abc")
    const mac_crc = convertCrc32ToMac(0x3524_41c2, &d.hash_key);
    try testing.expectEqual(@as(u32, 0x4363_f82b), mac_crc);

    var b2_abc: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&b2_abc, "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5");
    const mac_b2 = convertBlake2ToMac(&b2_abc, &d.hash_key);
    try expectHex(32, "e9c38842202812cc3824cdb6246d1ac9c25f16f27439d9aaba4aa8cf34b60b8b", &mac_b2);

    // Excessive iteration count (> 24) must fail
    try testing.expectError(error.KdfIterationsTooHigh, deriveRar5Key("pw", &salt, 25));
}

test "RAR3 deriveRar3Key full 0x40000 rounds and sha1_process_rar29 long-password quirk" {
    const salt1 = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var d_full = try deriveRar3Key("secret", &salt1);
    defer d_full.wipe();
    try expectHex(16, "31c357b1376d80dffec31a99de7e2db3", &d_full.key);
    try expectHex(16, "7925b7543e78586a13b94c393a7a6c88", &d_full.iv);

    const salt2 = [8]u8{ 9, 10, 11, 12, 13, 14, 15, 16 };
    var d_quirk = try deriveRar3KeyWithRounds("correct-horse-battery-staple-rar29-quirk!", &salt2, 256);
    defer d_quirk.wipe();
    try expectHex(16, "27b5ff6825910aff3f20d9711f9f1f3c", &d_quirk.key);
    try expectHex(16, "cddc7b6a6d580a16a75c90622089e62a", &d_quirk.iv);
}

test "AesCbcDecryptor AES-256-CBC multi-block chaining round-trip" {
    const key = [32]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const iv = [16]u8{ 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };
    const expected_plain = "RAR5 AES-256-CBC two-block test!"; // 32 bytes

    // Encrypt two CBC blocks manually using Aes256.initEnc to build ciphertext
    const enc = Aes256.initEnc(key);
    var buf: [32]u8 = undefined;
    var b0: [16]u8 = undefined;
    for (&b0, 0..) |*b, i| b.* = expected_plain[i] ^ iv[i];
    enc.encrypt(buf[0..16], &b0);

    var b1: [16]u8 = undefined;
    for (&b1, 0..) |*b, i| b.* = expected_plain[16 + i] ^ buf[i];
    enc.encrypt(buf[16..32], &b1);

    var dec = AesCbcDecryptor.initAes256(key, iv);
    try dec.decryptInPlace(&buf);
    try testing.expectEqualStrings(expected_plain, &buf);

    var bad: [15]u8 = @splat(0);
    try testing.expectError(error.UnalignedCiphertext, dec.decryptInPlace(&bad));
}

test "Crypt20 RAR 2.0/2.6 multi-block encrypt/decrypt round-trip" {
    var enc = Crypt20.init("retro-rar20");
    var dec = Crypt20.init("retro-rar20");

    const expected = "RAR 2.0 32-byte Feistel payload!";
    var buf: [32]u8 = expected.*;
    enc.encryptBlock(buf[0..16]);
    enc.encryptBlock(buf[16..32]);
    try testing.expect(!std.mem.eql(u8, expected, &buf));

    try dec.decryptInPlace(&buf);
    try testing.expectEqualStrings(expected, &buf);
}
