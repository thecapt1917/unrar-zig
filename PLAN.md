# UnRAR Pure Zig Port — Architecture & Implementation Plan

Pure native **Zig 0.17.1** port of `./unrar-source` (UnRAR 7.3.2), producing an embeddable `@import("unrar")` library module and a modern subcommand `unrar` CLI executable with **zero C++ / `libc++` dependencies** in both production and test builds.

> **UnRAR License Compliance:** Paragraph 2 of `./unrar-source/license.txt` (lines 13–21) must be included verbatim in `LICENSE` and in top-level source file doc comments, prohibiting use of the code to recreate the proprietary RAR compression algorithm.

---

## 1. Agreed Scope & Explicit Boundaries

| Area | In Scope | Skipped (YAGNI for v1) |
| :--- | :--- | :--- |
| **Toolchain & Build** | Pure Zig `0.17.1` (`build.zig` + `build.zig.zon` + `build.ps1`), zero C++ compiled even in tests | C++ FFI, `RARDLL` C-ABI `.so`/`.dll`, `default.sfx` stub |
| **Deliverables** | `@import("unrar")` Zig module + modern subcommand `unrar` CLI (`list`, `extract`, `test`, `cat`) | Legacy DOS-style CLI switches (`x`, `-o+`, `@listfile`, `i=<str>`) |
| **Archive Formats** | **Phase A:** RAR 5.0/7.0 (`RARFMT50`)<br>**Phase B:** RAR 3.x / 2.9 (`RARFMT15`, LZ29, PPMd-H, RARVM) | 1990s RAR 1.4 / 1.5 / 2.0 (`unpack15`, `unpack20`, `crypt1/2`) |
| **Archive Features** | Store & compressed, solid archives, encrypted data & headers (`-hp`), multi-volume (`.partN.rar`, `.r00`), SFX prefix scan, CRC32 & BLAKE2sp, RAR5 file copy-references | `.rev` Reed-Solomon recovery (`rs`/`rs16`/`recvol`), `RAR_SMP` multithreaded unpacker, QuickOpen cache, OS large pages |
| **I/O & Safety** | Zig 0.17 `std.Io` (`Reader` / `Writer` / `Dir`), pluggable volume opener (memory + disk), explicit `Allocator`, configurable `max_dict_size` guard (`512 MiB` default) | Unbounded 64 GiB allocations by default |
| **OS & Metadata** | Linux, Windows, macOS; timestamps, permissions, contained symlinks & hardlinks, strict `../` & symlink-escape checks | Windows NTFS ACLs, Alternate Data Streams, Mark-of-the-Web, POSIX `chown` |

---

## 2. What Zig `std` Replaces vs. What We Port

Replacing upstream's hand-rolled C++ infrastructure cuts ~34,165 LOC down to ~4,500–5,500 LOC of focused Zig:

| Upstream C++ Files (`unrar-source/`) | Zig 0.17 Replacement / Module |
| :--- | :--- |
| `sha1.cpp`, `sha256.cpp`, `rijndael.cpp`, `crc.cpp` | `std.crypto.hash.Sha1`, `sha2.Sha256`, `auth.hmac.sha2.HmacSha256`, `pwhash.pbkdf2`, `core.aes.Aes128/Aes256`, `std.hash.Crc32` |
| `blake2s*.cpp` (RAR5 8-leaf tree hash) | `src/blake2sp.zig` (~130 LOC — `std.crypto.hash.blake2.Blake2s256` hardcodes sequential `fanout=1`, whereas RAR5 requires `fanout=8, depth=2` + `last_node` flags) |
| `unicode.cpp`, `strfn.cpp`, `strlist.cpp`, `file.cpp`, `scantree.cpp`, `errhnd.cpp`, `global.cpp` | `std.unicode`, `std.Io`, `std.mem.Allocator`, Zig error unions (zero globals) |
| `getbits.cpp`, `rawread.cpp` | `src/bit_reader.zig` (32/64-bit MSB-first bit buffer + RAR5 `vint` reader) |
| `crypt3.cpp`, `crypt5.cpp` | `src/crypto.zig` (RAR5 PBKDF2-HMAC-SHA256 + AES-256-CBC stream; RAR3 SHA-1 KDF + AES-128-CBC stream) |
| `arcread.cpp`, `archive.cpp`, `headers*.hpp`, `encname.cpp` | `src/rar5_headers.zig` + `src/rar3_headers.zig` + `src/archive.zig` (SFX signature scan + format dispatch) |
| `volume.cpp` | `src/volume.zig` (pluggable `VolumeProvider` + `.partN.rar` and `.rar`/`.r00` naming resolver + split-stream reader) |
| `unpack.cpp`, `unpackinline.cpp`, `unpack50.cpp` | `src/huffman.zig` + `src/window.zig` (sliding dictionary + `max_dict_size` cap) + `src/unpack50.zig` (RAR5 LZ + `DELTA`/`E8`/`E8E9`/`ARM` filters) |
| `unpack30.cpp`, `model.cpp`, `suballoc.cpp`, `coder.cpp`, `rarvm.cpp` | `src/unpack30.zig` + `src/ppmd.zig` (PPMd Variant H + range coder) + `src/rarvm.zig` (RAR3 bytecode VM + standard filters) |
| `extract.cpp`, `pathfn.cpp`, `extinfo.cpp`, `ulinks.cpp`, `hardlinks.cpp` | `src/extract.zig` (solid state continuity, path sanitization, symlink/hardlink containment, timestamps/modes, RAR5 copy-references) |
| `rar.cpp`, `cmddata.cpp`, `list.cpp`, `uiconsole.cpp` | `src/main.zig` (modern subcommand CLI) |

---

## 3. Architecture & Data Flow

```mermaid
flowchart LR
    Src["Io.Reader + VolumeProvider"] --> Arc["Archive (SFX scan + Format dispatch)"]
    Arc --> H5["RAR5 Header Parser"]
    Arc --> H3["RAR3 Header Parser"]
    H5 & H3 --> Dec["AES-CBC Stream (RAR5 / RAR3)"]
    Dec --> Unp5["Unpack50 (LZ + 4 Filters)"]
    Dec --> Unp3["Unpack30 (LZ29 + PPMd-H + RARVM)"]
    Unp5 & Unp3 --> Hash["CRC32 / BLAKE2sp Verifier"]
    Hash --> OutW["*Io.Writer (Streaming / Memory)"]
    Hash --> OutFS["Safe Dir Extractor (Io.Dir)"]
```

### Public `@import("unrar")` API Sketch

```zig
pub const OpenOptions = struct {
    password: ?[]const u8 = null,
    max_dict_size: u64 = 512 * 1024 * 1024, // 512 MiB default DoS guard (RAR7 supports up to 64 GiB)
    max_sfx_scan: usize = 2 * 1024 * 1024,  // 2 MiB prefix scan for embedded Rar! signature
    volume_provider: ?VolumeProvider = null,
};

pub const ExtractDirOptions = struct {
    overwrite: enum { skip, overwrite, fail } = .fail,
    flatten_paths: bool = false,
    keep_broken: bool = false,
    allow_symlinks: bool = true, // strictly confined inside destination dir
};

pub const Archive = struct {
    pub fn openReader(allocator: Allocator, reader: *Io.Reader, opts: OpenOptions) !Archive;
    pub fn openPath(allocator: Allocator, io: Io, path: []const u8, opts: OpenOptions) !Archive;
    pub fn deinit(self: *Archive) void;

    /// Advance to the next file/directory/symlink entry header.
    pub fn next(self: *Archive) !?Entry;

    /// Stream-extract current entry to any Io.Writer (maintains solid dictionary state).
    pub fn extractCurrent(self: *Archive, writer: *Io.Writer) !void;

    /// Skip current entry (automatically decompresses into window if archive is solid).
    pub fn skipCurrent(self: *Archive) !void;

    /// High-level helper: extract all (or filtered) entries safely into dest_dir.
    pub fn extractToDir(self: *Archive, io: Io, dest_dir: Io.Dir, opts: ExtractDirOptions) !void;
};
```

> **Solid Archive Correctness:** In solid RAR archives, skipping entry $N$ and extracting entry $N+1$ corrupts the LZ/PPMd dictionary unless entry $N$ is still fed through the decompressor. `Archive` tracks `is_solid` so `skipCurrent()` transparently drains entry $N$ into a discard sink when solid continuity is required.

### Modern CLI Design (`src/main.zig`)

```text
unrar list    [--password <pw>] [--long] <archive.rar>
unrar test    [--password <pw>] [--max-dict <bytes>] <archive.rar> [paths...]
unrar extract [--password <pw>] [-o|--output <dir>] [--overwrite|--skip] [--flat] [--keep-broken] [--max-dict <bytes>] <archive.rar> [paths...]
unrar cat     [--password <pw>] <archive.rar> <entry-path>
```

---

## 4. Project Layout

```text
/mnt/d/DEV/Zig/unrar/
├── build.zig
├── build.zig.zon
├── LICENSE
├── PLAN.md
├── src/
│   ├── root.zig          # Public @import("unrar") exports
│   ├── main.zig          # Modern subcommand CLI
│   ├── bit_reader.zig    # MSB-first bit buffer + RAR5 vint reader
│   ├── blake2sp.zig      # 8-leaf parallel tree BLAKE2s256 for RAR5
│   ├── crypto.zig        # RAR5 AES-256-CBC/PBKDF2 & RAR3 AES-128-CBC/SHA-1 KDF
│   ├── rar5_headers.zig  # RAR 5.0/7.0 block & extra-record parser
│   ├── rar3_headers.zig  # RAR 3.x block parser + encname Unicode decoder
│   ├── archive.zig       # SFX scan, format dispatch, iterator & solid state
│   ├── volume.zig        # VolumeProvider + .partN.rar / .r00 split reader
│   ├── huffman.zig       # Canonical Huffman table builder & quick-decode lut
│   ├── window.zig        # Sliding dictionary buffer + max_dict_size guard
│   ├── unpack50.zig      # RAR 5.0/7.0 LZ decompressor + DELTA/E8/E8E9/ARM filters
│   ├── unpack30.zig      # RAR 3.x LZ29 + PPMd/RARVM dispatcher
│   ├── ppmd.zig          # PPMd Variant H + SubAllocator + range coder
│   ├── rarvm.zig         # RARVM bytecode interpreter + 7 standard filters
│   └── extract.zig       # Safe Io.Dir extraction, links, timestamps, copy-refs
├── test/
│   └── fixtures/         # Committed binary RAR5 & RAR3 test archives
└── unrar-source/         # Untouched C++ 7.3.2 reference source (read-only)
```

---

## 5. Phased Implementation & Verification Plan

Every phase leaves `zig build` and `zig build test` passing using **100% pure Zig** synthetic bitstream tests and committed `.rar` binary fixtures in `test/fixtures/`.

- [x] **Phase 1 — Scaffold, Primitives & Checksums**
  - Create `build.zig`, `build.zig.zon`, `LICENSE` (with mandatory UnRAR clause), `src/root.zig`, `src/bit_reader.zig` (bitstream + `vint`), `src/blake2sp.zig`, and `src/crypto.zig` (RAR5 AES-256-CBC + PBKDF2-HMAC-SHA256 & password check value; RAR3 SHA-1 KDF + AES-128-CBC).
  - **Verify:** `zig build test` passes unit vectors for `vint` edge cases, 8-leaf `BLAKE2sp` (single-leaf, exact 8-leaf boundary, multi-chunk), RAR5 PBKDF2 key/PwdCheck derivation (matching `unrar-source/crypt5.cpp`), and RAR3 key derivation (matching `unrar-source/crypt3.cpp`).

- [x] **Phase 2 — RAR 5.0/7.0 Headers, Store, SFX & Encrypted Headers**
  - Implement `src/rar5_headers.zig` (SFX `Rar!\x1a\x07\x01\x00` scan, header CRC32, main/file/service/endarc/crypt blocks, extra records: crypt, hashes, mtime/ctime/atime, redir/symlink/copy-ref) and `Archive` iteration + `store` (`method == 0`) extraction + CRC32/BLAKE2sp check.
  - **Verify:** `zig build test` parses plain, SFX-prefixed, and `-hp` header-encrypted RAR5 archives and extracts stored & encrypted-stored files into `Io.Writer.Allocating`.

- [x] **Phase 3 — RAR 5.0/7.0 LZ Decompression, Filters & Solid Archives**
  - Implement `src/huffman.zig`, `src/window.zig` (power-of-two + RAR7 fractional dictionary sizes + `max_dict_size` enforcement), and `src/unpack50.zig` (Huffman tables, literal/match/rep decoding, `DELTA`, `E8`, `E8E9`, and `ARM` byte filters, solid window retention).
  - **Verify:** `zig build test` decompresses RAR5 LZ blocks, all 4 filter types, solid multi-file sequences (including `skipCurrent` followed by `extractCurrent`), and rejects oversized dictionaries cleanly with `error.DictionaryTooLarge`.

- [x] **Phase 4 — Multi-Volume Spanning, Safe Filesystem Extraction & CLI**
  - Implement `src/volume.zig` (split-data reader across volume boundaries + `.partN.rar` and `.rar`/`.r00` naming rules), `src/extract.zig` (`Io.Dir` extraction, `../` & symlink-escape guards, timestamps/modes, hardlinks/symlinks, RAR5 file copy-references), and `src/main.zig` (`list`, `test`, `extract`, `cat`).
  - **Verify:** `zig build test` tests multi-volume boundary splits (in-memory & disk), rejects malicious `../` and escaping symlink targets, preserves RAR5 copy-references, and runs end-to-end CLI subcommand tests.

- [x] **Phase 5 — RAR 3.x Headers, LZ29 & Encrypted RAR3**
  - Implement `src/rar3_headers.zig` (`Rar!\x1a\x07\x00`, `encname` Unicode filename decoder, 64-bit `HIGH_PACK_SIZE`, salt, `-hp` encrypted blocks) and `src/unpack30.zig` LZ29 path + multi-volume old/new numbering.
  - **Verify:** `zig build test` decodes RAR3 `encname` Unicode vectors and extracts plain, solid, split, and AES-128 encrypted RAR3 LZ29 fixtures.

- [x] **Phase 6 — RAR 3.x PPMd Variant H & RARVM Bytecode Filters**
  - Implement `src/ppmd.zig` (SubAllocator, range coder, SEE2, order-model state machine from `unrar-source/model.cpp` & `suballoc.cpp`) and `src/rarvm.zig` (RARVM instruction set + 7 recognized standard filters from `unrar-source/rarvm.cpp`), wired into `unpack30.zig`.
  - **Verify:** `zig build test` passes PPMd-H text compression fixtures, RARVM standard filter & custom bytecode execution tests, and malformed-bytecode bounds/cycle-limit safety tests.
