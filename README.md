# unrar-zig

Pure native **Zig 0.17.1** port of UnRAR 7.3.2 — zero C++ / `libc++` dependencies, providing an embeddable `@import("unrar")` library module and a modern subcommand `unrar` CLI.

## Supported Features

- **RAR 5.0 / 7.0 (`RARFMT50`):** Vint headers, store & LZ decompression (including RAR7 fractional dictionaries up to configurable `max_dict_size` and optional multithreaded parallel block decoding via `--threads`), `DELTA`/`E8`/`E8E9`/`ARM` byte filters, solid archives, AES-256-CBC + PBKDF2-HMAC-SHA256 (`-p` & `-hp` encrypted headers), CRC32 & 8-leaf BLAKE2sp (including password-MAC'd hashes), file copy-references, and archive comments (`CMT`).
- **RAR 3.x / 2.9 & RAR 2.0 / 2.6 (`RARFMT15`):** Headers with `LHD_LARGE` 64-bit sizes, `encname` Unicode filenames, DOS + `LHD_EXTTIME` timestamps, LZ29, PPMd Variant H (12-byte offset-addressed `SubAllocator`), RARVM standard filters (`E8`, `E8E9`, `ITANIUM`, `DELTA`, `RGB`, `AUDIO`), RAR 2.0/2.6 LZ20 + adaptive audio predictor + `Crypt20` cipher, solid archives, AES-128-CBC + SHA-1 `rar29` KDF (`-p` & `-hp`), and archive comments (`CMT`, UTF-8 & UTF-16LE).
- **Archive & Safety Features:** Single-pass SFX prefix scanning, multi-volume spanning (`.partN.rar` and legacy `.rar`/`.r00`), `std.Io` streaming & `Io.Dir` extraction, strict `../` / drive-letter / symlink-escape containment, and default `512 MiB` dictionary OOM guard.

> **Not included:** 1990s RAR 1.4/1.5, `.rev` Reed-Solomon recovery volumes, QuickOpen index cache, Windows NTFS ACLs/ADS/MOTW, and POSIX `chown`.

## Building & Testing (Zig 0.17.1)

```powershell
# Windows PowerShell helper
.\build.ps1                        # Build + unit tests + CLI smoke tests
.\build.ps1 -Action test           # Pure Zig unit tests
.\build.ps1 -Action fuzz           # Run Zig 0.17.1 coverage-guided fuzz tests
.\build.ps1 -Action release        # Optimized (-Doptimize=fast) build + tests + smoke
.\build.ps1 -Action clean          # Remove zig-out and .zig-cache
```

Or directly with `zig`:

```sh
zig build -Doptimize=fast
zig build test
zig build test --fuzz -Doptimize=safe
```

## CLI Usage

```sh
unrar list    [--password <pw>] [--long] <archive.rar>
unrar test    [--password <pw>] [--threads <N>] [--max-dict <bytes>] <archive.rar> [paths...]
unrar extract [--password <pw>] [-o|--output <dir>] [--overwrite|--skip]
              [--flat] [--keep-broken] [--no-symlinks] [--threads <N>]
              [--max-dict <bytes>] <archive.rar> [paths...]
unrar cat     [--password <pw>] [--threads <N>] <archive.rar> <entry-path>
unrar comment [--password <pw>] <archive.rar>
```

## Library Usage (`@import("unrar")`)

Add as a Zig package dependency:

```sh
zig fetch --save git+https://github.com/thecapt1917/unrar-zig#v0.1.0
```

Wire the module in your `build.zig`:

```zig
const unrar_dep = b.dependency("unrar_zig", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("unrar", unrar_dep.module("unrar"));
```

Extract an archive in Zig:

```zig
const std = @import("std");
const unrar = @import("unrar");

pub fn extractArchive(allocator: std.mem.Allocator, io: std.Io, archive_path: []const u8, dest: std.Io.Dir) !void {
    var arc = try unrar.Archive.openPath(allocator, io, archive_path, .{
        .password = null,
        .max_dict_size = 512 * 1024 * 1024,
    });
    defer arc.deinit();

    _ = try arc.extractToDir(io, dest, .{
        .overwrite = .fail,
    });
}
```

For in-memory or custom stream extraction, use `unrar.Archive.openReader(allocator, reader, opts)` and iterate with `while (try arc.next()) |entry|` + `arc.extractCurrent(writer)`.

## License

Derived from UnRAR portable source code (Copyright (c) 1993–2026 Alexander L. Roshal). See [LICENSE](LICENSE).

> UnRAR source code may be used in any software to handle RAR archives without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible archiver and to re-create RAR compression algorithm, which is proprietary. Distribution of modified UnRAR source code in separate form or as a part of other software is permitted, provided that full text of this paragraph, starting from "UnRAR source code" words, is included in license, or in documentation if license is not available, and in source code comments of resulting package.
