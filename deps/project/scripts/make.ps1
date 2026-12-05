# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/make.ps1
# Verzia: 0.2.0
# Datum: 16.11.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Nativen Windows build, instalacia kniznic a spustenie klienta.
# Vyuzite zdroje:
# - CMake: https://cmake.org/cmake/help/latest/
# - vcpkg: https://learn.microsoft.com/vcpkg/
# Podrobnosti: deps/project/docs/INSTALLATION.md

param(
    [ValidateSet("build", "test", "clean")]
    [string]$Action = "build",
    [int]$Jobs = 2,
    [string]$WorkRoot = $env:LOCALAPPDATA
)

$ErrorActionPreference = "Stop"
$Repo = [IO.Path]::GetFullPath(
    (Resolve-Path (Join-Path $PSScriptRoot "../../..")).ProviderPath)
$Tools = Join-Path $WorkRoot "pqkryvos-tools"
$Work = Join-Path $WorkRoot "pqkryvos-windows"
$Source = Join-Path $Work "source"
$Build = Join-Path $Work "build"
$Package = Join-Path $Work "cli"
$Deps = Join-Path $Work "vcpkg-installed"
$Vcpkg = if ($env:VCPKG_ROOT) {
    $env:VCPKG_ROOT
} else {
    Join-Path $Tools "vcpkg"
}

if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    $Cmake = Get-ChildItem `
        (Join-Path $env:LOCALAPPDATA `
            "Microsoft/WinGet/Packages/Kitware.CMake_*") `
        -Filter "cmake.exe" -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($Cmake) {
        $env:PATH = "$($Cmake.DirectoryName);$env:PATH"
    }
}

if ($Action -eq "clean") {
    foreach ($Target in @($Build, $Package)) {
        if (Test-Path -LiteralPath $Target) {
            $Full = [IO.Path]::GetFullPath($Target)
            if (-not $Full.StartsWith($Work,
                    [StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing to remove a path outside the build folder."
            }
            Remove-Item -LiteralPath $Full -Recurse -Force
        }
    }
    exit 0
}

foreach ($Name in @("cmake", "git", "robocopy")) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Install $Name and add it to PATH before building."
    }
}
if (!$env:MINGW_BIN -and (Get-Command g++ -ErrorAction SilentlyContinue)) {
    $env:MINGW_BIN = Split-Path -Parent (Get-Command g++).Source
}
foreach ($Name in @("g++.exe", "mingw32-make.exe")) {
    if (!$env:MINGW_BIN -or
        !(Test-Path -LiteralPath (Join-Path $env:MINGW_BIN $Name))) {
        throw "Set MINGW_BIN to a MinGW-w64 compiler and make directory."
    }
}

# Link against the installed SDK and load its DLLs beside the executable.
$OpenSslRoot = $env:OPENSSL_ROOT_DIR
if (!$OpenSslRoot) {
    $OpenSsl = Get-Command openssl.exe -CommandType Application |
        Select-Object -First 1
    $OpenSslRoot = Split-Path -Parent (Split-Path -Parent $OpenSsl.Source)
}
$OpenSslRoot = (Resolve-Path -LiteralPath $OpenSslRoot).ProviderPath
$OpenSslBin = Join-Path $OpenSslRoot "bin"
$OpenSslDlls = foreach ($Library in @("crypto", "ssl")) {
    $Dll = Get-ChildItem -LiteralPath $OpenSslBin -File `
        -Filter "lib$Library-*.dll"
    if (@($Dll).Count -ne 1) {
        throw "Expected one OpenSSL $Library DLL in $OpenSslBin."
    }
    $Dll.FullName
}

$Runtime = Join-Path $Deps "x64-mingw-dynamic/bin"
$env:PATH = "$env:MINGW_BIN;$Runtime;$env:PATH"
New-Item -ItemType Directory -Force -Path $Tools, $Work | Out-Null
Set-Location $Work
if (-not (Test-Path (Join-Path $Vcpkg "bootstrap-vcpkg.bat"))) {
    if (Test-Path -LiteralPath $Vcpkg) {
        throw "VCPKG_ROOT does not contain the vcpkg source repository."
    }
    & git clone --depth 1 https://github.com/microsoft/vcpkg.git $Vcpkg
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if (-not (Test-Path (Join-Path $Vcpkg "vcpkg.exe"))) {
    & (Join-Path $Vcpkg "bootstrap-vcpkg.bat") -disableMetrics
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (Test-Path -LiteralPath $Source) {
    $SourceFull = [IO.Path]::GetFullPath($Source)
    $WorkFull = [IO.Path]::GetFullPath($Work).TrimEnd('\') + '\'
    if (-not $SourceFull.StartsWith(
            $WorkFull,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to replace a source folder outside the work area."
    }
}
$CopyArgs = @(
    $Repo,
    $Source,
    "/MIR",
    "/XD",
    (Join-Path $Repo ".git"),
    (Join-Path $Repo ".agents"),
    (Join-Path $Repo "build"),
    (Join-Path $Repo "test-data"),
    "/XF",
    "aqtinstall.log",
    "/NFL",
    "/NDL",
    "/NJH",
    "/NJS",
    "/NP",
    "/R:2",
    "/W:1"
)
& robocopy @CopyArgs
if ($LASTEXITCODE -gt 7) { exit $LASTEXITCODE }

$env:VCPKG_ROOT = $Vcpkg
$Triplet = Join-Path $Source "deps/project/cmake/triplets"
& (Join-Path $Vcpkg "vcpkg.exe") install `
    "gmp:x64-mingw-dynamic" `
    "libsodium:x64-mingw-dynamic" `
    "simdjson:x64-mingw-dynamic" `
    "--host-triplet=x64-mingw-dynamic" `
    "--overlay-triplets=$Triplet" `
    "--x-install-root=$Deps"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$CmakeArgs = @(
    "-S", $Source,
    "-B", $Build,
    "-G", "MinGW Makefiles",
    "-U", "OPENSSL_*", "-U", "LIB_EAY", "-U", "SSL_EAY",
    "-DOPENSSL_ROOT_DIR=$OpenSslRoot",
    "-DCMAKE_BUILD_TYPE=Release",
    "-DCMAKE_MAKE_PROGRAM=$(Join-Path $env:MINGW_BIN 'mingw32-make.exe')"
)
# Older builds used the vcpkg toolchain for the application.
$Cache = Join-Path $Build "CMakeCache.txt"
if ((Test-Path -LiteralPath $Cache) -and
    (Select-String -LiteralPath $Cache -Quiet `
        -Pattern '^CMAKE_TOOLCHAIN_FILE:[^=]+=.+')) {
    $CmakeArgs = @("--fresh") + $CmakeArgs
}
& cmake @CmakeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cmake --build $Build --parallel $Jobs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& (Join-Path $Source "deps/project/scripts/build_native_proof.ps1") `
    -ProjectRoot $Source `
    -BuildRoot $Build `
    -VcpkgRoot $Vcpkg `
    -InstalledRoot $Deps `
    -MinGWBin $env:MINGW_BIN `
    -Jobs $Jobs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

New-Item -ItemType Directory -Force -Path $Package | Out-Null
Copy-Item -LiteralPath $OpenSslDlls -Destination $Build -Force
Copy-Item -LiteralPath $OpenSslDlls -Destination $Package -Force
foreach ($Name in @("vote-client", "vote-node", "vote-setup")) {
    Copy-Item -LiteralPath (Join-Path $Build "$Name.exe") `
        -Destination $Package -Force
}
$Proof = Join-Path $Build "native-proof-host/main/pqvote-proof.exe"
Copy-Item -LiteralPath $Proof -Destination $Package -Force
foreach ($Name in @("libgomp-1.dll", "libstdc++-6.dll",
                    "libgcc_s_seh-1.dll", "libwinpthread-1.dll")) {
    Copy-Item -LiteralPath (Join-Path $env:MINGW_BIN $Name) `
        -Destination $Package -Force
}
$Runtime = Join-Path $Deps "x64-mingw-dynamic/bin"
Get-ChildItem -LiteralPath $Runtime -Filter "*.dll" |
    Where-Object Name -NotMatch '^lib(crypto|ssl)-[0-9].*\.dll$' |
    ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $Package -Force
    }
if ($Action -eq "test") {
    & ctest --test-dir $Build --output-on-failure
    exit $LASTEXITCODE
}
