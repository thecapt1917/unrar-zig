<#
.SYNOPSIS
    Windows build, unit-test, and CLI smoke-test runner for the pure Zig UnRAR port (Zig 0.17.1+).

.EXAMPLE
    .\build.ps1
    .\build.ps1 -Action build -Optimize fast
    .\build.ps1 -Action test
    .\build.ps1 -Action fuzz
    .\build.ps1 -Action release
    .\build.ps1 -Action clean
#>
[CmdletBinding()]
param(
    [ValidateSet("all", "build", "test", "smoke", "fuzz", "release", "clean")]
    [string]$Action = "all",

    [ValidateSet("debug", "safe", "fast", "small", "Debug", "ReleaseSafe", "ReleaseFast", "ReleaseSmall")]
    [string]$Optimize = "debug",

    [string]$ZigExe = "zig"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    Write-Host "==> $Label" -ForegroundColor Cyan
    Write-Host "    $Exe $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

Push-Location $PSScriptRoot
try {
    if ($Action -eq "clean") {
        foreach ($dir in @("zig-out", ".zig-cache")) {
            if (Test-Path $dir) {
                Write-Host "Removing $dir..." -ForegroundColor Yellow
                Remove-Item -Recurse -Force $dir
            }
        }
        Write-Host "Clean complete." -ForegroundColor Green
        return
    }

    if (-not (Get-Command $ZigExe -ErrorAction SilentlyContinue)) {
        throw "Zig executable '$ZigExe' not found in PATH. Pass -ZigExe C:\path\to\zig.exe or add Zig 0.17.1 to PATH."
    }

    $Optimize = switch ($Optimize) {
        "Debug"        { "debug" }
        "ReleaseSafe"  { "safe" }
        "ReleaseFast"  { "fast" }
        "ReleaseSmall" { "small" }
        default        { $Optimize.ToLowerInvariant() }
    }

    if ($Action -eq "release") {
        $Optimize = "fast"
    }

    $zigVer = (& $ZigExe version).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query '$ZigExe version'."
    }
    Write-Host "Using Zig $zigVer (Optimize=$Optimize)" -ForegroundColor Green

    if ($Action -eq "fuzz") {
        Invoke-Checked -Label "Running Zig 0.17.1 coverage-guided fuzz tests (Ctrl+C to stop)" -Exe $ZigExe -Arguments @(
            "build",
            "test",
            "--fuzz",
            "-Doptimize=$Optimize"
        )
        return
    }

    if ($Action -in @("all", "build", "smoke", "release")) {
        Invoke-Checked -Label "Compiling unrar library & CLI" -Exe $ZigExe -Arguments @(
            "build",
            "-Doptimize=$Optimize",
            "--summary",
            "all"
        )
    }

    if ($Action -in @("all", "test", "release")) {
        Invoke-Checked -Label "Running pure Zig unit tests (Phases 1-6 + fuzz corpus)" -Exe $ZigExe -Arguments @(
            "build",
            "test",
            "-Doptimize=$Optimize",
            "--summary",
            "all"
        )
    }

    if ($Action -in @("all", "smoke", "release")) {
        $unrarBin = Join-Path $PSScriptRoot "zig-out\bin\unrar.exe"
        if (-not (Test-Path $unrarBin)) {
            throw "Expected binary not found at $unrarBin"
        }

        $plainRar = Join-Path $PSScriptRoot "test\fixtures\plain_store.rar"
        $encRar   = Join-Path $PSScriptRoot "test\fixtures\enc_store.rar"
        $hpRar    = Join-Path $PSScriptRoot "test\fixtures\hp_enc_store.rar"

        Invoke-Checked -Label "Smoke: list plain RAR5 archive" -Exe $unrarBin -Arguments @("list", "--long", $plainRar)
        Invoke-Checked -Label "Smoke: test plain RAR5 archive" -Exe $unrarBin -Arguments @("test", $plainRar)
        Invoke-Checked -Label "Smoke: cat stored entry from plain RAR5 archive" -Exe $unrarBin -Arguments @("cat", $plainRar, "docs/hello.txt")
        Write-Host ""
        Invoke-Checked -Label "Smoke: test encrypted-file RAR5 archive" -Exe $unrarBin -Arguments @("test", "--password", "secret-rar5", $encRar)
        Invoke-Checked -Label "Smoke: test -hp header-encrypted RAR5 archive" -Exe $unrarBin -Arguments @("test", "--password", "secret-rar5", $hpRar)

        $smokeDir = Join-Path $PSScriptRoot "zig-out\smoke-extract"
        if (Test-Path $smokeDir) { Remove-Item -Recurse -Force $smokeDir }
        try {
            Invoke-Checked -Label "Smoke: extract plain RAR5 archive to dir" -Exe $unrarBin -Arguments @("extract", "--overwrite", "--no-symlinks", "-o", $smokeDir, $plainRar)
            $extractedFile = Join-Path $smokeDir "docs\hello.txt"
            if (-not (Test-Path $extractedFile)) {
                throw "Expected extracted file not found: $extractedFile"
            }
            $content = Get-Content -Raw -Path $extractedFile
            if ($content -ne "Hello from pure Zig 0.17.1 UnRAR!") {
                throw "Unexpected extracted content: $content"
            }
        }
        finally {
            if (Test-Path $smokeDir) { Remove-Item -Recurse -Force $smokeDir }
        }
    }

    Write-Host "`nAll requested steps ($Action) succeeded." -ForegroundColor Green
}
finally {
    Pop-Location
}
