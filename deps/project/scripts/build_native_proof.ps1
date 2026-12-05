# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/build_native_proof.ps1
# Verzia: 0.1.0
# Datum: 13.11.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Zostavenie Goldilocks dokazoveho programu pre Windows.
# Vyuzite zdroje: https://github.com/HicolasNuber/pqkryvos
# Podrobnosti: deps/project/docs/INSTALLATION.md

param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectRoot,
    [Parameter(Mandatory = $true)]
    [string]$BuildRoot,
    [Parameter(Mandatory = $true)]
    [string]$VcpkgRoot,
    [Parameter(Mandatory = $true)]
    [string]$InstalledRoot,
    [Parameter(Mandatory = $true)]
    [string]$MinGWBin,
    [int]$Jobs = 2
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path
New-Item -ItemType Directory -Force -Path $BuildRoot | Out-Null
$BuildRoot = (Resolve-Path -LiteralPath $BuildRoot).Path

$SourceDir = Join-Path $BuildRoot "native-proof-host-src"
$ProofBuild = Join-Path $BuildRoot "native-proof-host"
$Expected = Join-Path $BuildRoot "native-proof-host-src"
if ([IO.Path]::GetFullPath($SourceDir) -ne
    [IO.Path]::GetFullPath($Expected)) {
    throw "Unsafe proof source path."
}
if (Test-Path -LiteralPath $SourceDir) {
    Remove-Item -LiteralPath $SourceDir -Recurse -Force
}
Copy-Item -LiteralPath (Join-Path $ProjectRoot `
    "deps/pqkryvos/libiop") -Destination $SourceDir -Recurse

# POSIX u_long is unavailable in MinGW; keep its 64-bit Linux width.
foreach ($Suffix in @("hpp", "tcc")) {
    $File = Join-Path $SourceDir "libiop/algebra/field_subset/subgroup.$Suffix"
    $Content = [IO.File]::ReadAllText($File) -replace '\bu_long\b', `
        'unsigned long long'
    [IO.File]::WriteAllText($File, $Content, [Text.UTF8Encoding]::new($false))
}
$LibFfCmake = Join-Path $SourceDir "depends/libff/CMakeLists.txt"
$Content = [IO.File]::ReadAllText($LibFfCmake).Replace(
    'IMPORTED_LOCATION ${GMP_LIBRARY}', 'IMPORTED_IMPLIB ${GMP_LIBRARY}')
[IO.File]::WriteAllText($LibFfCmake, $Content, [Text.UTF8Encoding]::new($false))
$Sponge = Join-Path $SourceDir 'libiop/bcs/hashing/algebraic_sponge.hpp'
$Content = [IO.File]::ReadAllText($Sponge).Replace(
    'algebraic_sponge<FieldT>(', 'algebraic_sponge(')
[IO.File]::WriteAllText($Sponge, $Content, [Text.UTF8Encoding]::new($false))
$Bigint = Join-Path $SourceDir `
    'depends/libff/libff/algebra/field_utils/bigint.tcc'
$Content = [IO.File]::ReadAllText($Bigint).Replace(
    'mpz_get_ui(k)', 'mpz_getlimbn(k, 0)')
$Content = $Content.Replace(
    '        mpz_add_ui(r, r, this->data[i]);',
    "        mpz_t limb;`n" +
    "        mpz_init(limb);`n" +
    "        mpz_import(limb, 1, -1, sizeof(mp_limb_t), 0, 0,`n" +
    "                   &this->data[i]);`n" +
    "        mpz_add(r, r, limb);`n" +
    '        mpz_clear(limb);')
[IO.File]::WriteAllText($Bigint, $Content, [Text.UTF8Encoding]::new($false))
$Ligero = Join-Path $SourceDir `
    'libiop/protocols/encoded/ligero/ligero.tcc'
$Content = [IO.File]::ReadAllText($Ligero).Replace(
    '    libff::leave_block("Generate extended witness and auxiliary ' +
    'witness");',
    "    auxiliary_only_witness.resize(this->matrix_width_, FieldT(0));`n" +
    '    libff::leave_block("Generate extended witness and auxiliary ' +
    'witness");')
$Content = $Content.Replace('&auxiliary_only_witness[start]',
    'auxiliary_only_witness.data() + start')
$Content = $Content.Replace('&auxiliary_only_witness[end]',
    'auxiliary_only_witness.data() + end')
[IO.File]::WriteAllText($Ligero, $Content, [Text.UTF8Encoding]::new($false))

$Fft = Join-Path $SourceDir "libiop/algebra/fft.tcc"
$Content = [IO.File]::ReadAllText($Fft)
$FftLoop = '        for (size_t k = 0; k < n; k += 2*m)'
if (-not $Content.Contains($FftLoop)) {
    throw "Could not find the expected Goldilocks FFT loop."
}
$FftPragma = "        #pragma omp parallel for schedule(static) " + `
    "if(n >= 32768)"
$Content = $Content.Replace($FftLoop, "$FftPragma`n$FftLoop")
[IO.File]::WriteAllText($Fft, $Content, [Text.UTF8Encoding]::new($false))

$RootCmake = Join-Path $SourceDir "CMakeLists.txt"
$RootText = Get-Content -LiteralPath $RootCmake -Raw
$BoostBlock = @'
if("${CPPDEBUG}")
else()
  FIND_PACKAGE( Boost 1.40 COMPONENTS program_options REQUIRED )
  INCLUDE_DIRECTORIES( ${Boost_INCLUDE_DIR} )
endif()
'@
$RootText = $RootText.Replace($BoostBlock, "")
[IO.File]::WriteAllText(
    $RootCmake,
    $RootText,
    [Text.UTF8Encoding]::new($false))

$LibFfFile = Join-Path $SourceDir "depends/libff/libff/CMakeLists.txt"
$Lines = Get-Content -LiteralPath $LibFfFile
$Lines = $Lines | Where-Object {
    $_ -notmatch '^\s*algebra/curves/.*\.cpp\s*$' -and
    $_ -notmatch '^\s*algebra/fields/binary/.*\.cpp\s*$' -and
    $_ -notmatch '^\s*algebra/fields/goldilocks_(field|pp)\.cpp\s*$'
}
[IO.File]::WriteAllLines(
    $LibFfFile,
    [string[]]$Lines,
    [Text.UTF8Encoding]::new($false))

$MainCmake = Join-Path $SourceDir "main/CMakeLists.txt"
$ProofCmake = Join-Path $ProjectRoot "deps/project/cmake/native_proof.cmake"
$ProofCmake = $ProofCmake.Replace('\', '/')
[IO.File]::AppendAllText(
    $MainCmake,
    "`ninclude(`"$ProofCmake`")`n",
    [Text.UTF8Encoding]::new($false))

$Toolchain = Join-Path $VcpkgRoot "scripts/buildsystems/vcpkg.cmake"
$Triplets = Join-Path $ProjectRoot "deps/project/cmake/triplets"
$MakeProgram = Join-Path $MinGWBin "mingw32-make.exe"
$Arguments = @(
    "-S", $SourceDir,
    "-B", $ProofBuild,
    "-G", "MinGW Makefiles",
    "-DCMAKE_BUILD_TYPE=Release",
    "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
    "-DBENCHMARK_ENABLE_TESTING=OFF",
    "-DMULTICORE=ON",
    "-DUSE_ASM=OFF",
    "-DWITH_PROCPS=OFF",
    "-DCMAKE_MAKE_PROGRAM=$MakeProgram",
    "-DCMAKE_TOOLCHAIN_FILE=$Toolchain",
    "-DVCPKG_TARGET_TRIPLET=x64-mingw-dynamic",
    "-DCMAKE_EXE_LINKER_FLAGS=-L$InstalledRoot/x64-mingw-dynamic/lib",
    "-DVCPKG_OVERLAY_TRIPLETS=$Triplets",
    "-DVCPKG_INSTALLED_DIR=$InstalledRoot"
)
& cmake @Arguments
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cmake --build $ProofBuild --target pqvote-proof --parallel $Jobs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cmake --build $ProofBuild --target pqvote-fast-field-tests --parallel $Jobs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:PATH = "$MinGWBin;$InstalledRoot/x64-mingw-dynamic/bin;$env:PATH"
& (Join-Path $ProofBuild "main/pqvote-fast-field-tests.exe")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
