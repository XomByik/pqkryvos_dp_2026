#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/build_native_proof.sh
# Verzia: 0.1.0
# Datum: 14.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Zostavenie nativneho Ligero programu iba pre Goldilocks.
#
# Vyuzite zdroje:
# - PQKryvos: https://github.com/HicolasNuber/pqkryvos
# - CMake: https://cmake.org/cmake/help/latest/
#
# Podrobnosti: deps/project/docs/INSTALLATION.md

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
jobs="${JOBS:-2}"
proof_root="${PQVOTE_PROOF_BUILD_ROOT:-$root/build}"
source_dir="$proof_root/native-proof-host-src"
build_dir="$proof_root/native-proof-host"

if ! command -v cmake >/dev/null 2>&1; then
    echo "cmake was not found" >&2
    exit 1
fi

mkdir -p "$proof_root"
if [[ "$source_dir" != "$proof_root/native-proof-host-src" ]]; then
    echo "unsafe native proof source path" >&2
    exit 1
fi
upstream="$root/deps/pqkryvos"
stamp="$source_dir/.pqvote-source"
# Opakovane pouzi CMake objekty, kym su zdroje a nase zaplaty nezmenene.
signature=$(
    {
        sha256sum "${BASH_SOURCE[0]}"
        tar -cf - -C "$upstream" libiop | sha256sum
    } | sha256sum
)
if [[ ! -f "$stamp" || "$(<"$stamp")" != "$signature" ]]; then
    rm -rf -- "$source_dir"
    cp -a "$root/deps/pqkryvos/libiop" "$source_dir"

    # Posledny riadok moze obsahovat vyplnenie za povodny vektor svedka.
    ligero="$source_dir/libiop/protocols/encoded/ligero/ligero.tcc"
    marker='libff::leave_block("Generate extended witness'
    marker+=' and auxiliary witness")'
    padding='auxiliary_only_witness.resize(this->matrix_width_, FieldT(0));'
    sed -i "/$marker/i\\    $padding" "$ligero"
    start='s/\&auxiliary_only_witness\[start\]/'
    start+='auxiliary_only_witness.data() + start/'
    end='s/\&auxiliary_only_witness\[end\]/'
    end+='auxiliary_only_witness.data() + end/'
    sed -i \
        -e "$start" \
        -e "$end" \
        "$ligero"

    # Motylikove bloky zapisuju disjunktnu pamat a mozu bezat paralelne.
    fft="$source_dir/libiop/algebra/fft.tcc"
    fft_loop='        for (size_t k = 0; k < n; k += 2*m)'
    if ! grep -Fq "$fft_loop" "$fft"; then
        echo "Could not find the expected Goldilocks FFT loop." >&2
        exit 1
    fi
    fft_pattern='/        for (size_t k = 0; k < n; k += 2\*m)/'
    fft_pragma='i\        #pragma omp parallel for schedule(static)'
    fft_pragma+=' if(n >= 32768)'
    sed -i "$fft_pattern$fft_pragma" "$fft"

    # Obvody hlasov pouzivaju vyhradne konecne pole Goldilocks.
    sed -i \
        -e '/^[[:space:]]*algebra\/curves\/.*\.cpp[[:space:]]*$/d' \
        -e '/^[[:space:]]*algebra\/fields\/binary\/.*\.cpp[[:space:]]*$/d' \
        -e '/algebra\/fields\/goldilocks_field\.cpp[[:space:]]*$/d' \
        -e '/algebra\/fields\/goldilocks_pp\.cpp[[:space:]]*$/d' \
        "$source_dir/depends/libff/libff/CMakeLists.txt"

    proof_cmake="$root/deps/project/cmake/native_proof.cmake"
    printf '\ninclude("%s")\n' "$proof_cmake" \
        >> "$source_dir/main/CMakeLists.txt"
    printf '%s\n' "$signature" > "$stamp"
fi

# Zachovaj povodnu verziu prekladaca pre starsie zdroje kniznice Ligero.
proof_cxx=${CXX:-c++}
if [[ -z "${CXX:-}" ]] && command -v g++-14 >/dev/null 2>&1; then
    proof_cxx=g++-14
fi
cmake -S "$source_dir" -B "$build_dir" \
    -DCMAKE_CXX_COMPILER="$proof_cxx" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DBENCHMARK_ENABLE_TESTING=OFF \
    -DMULTICORE=ON \
    -DUSE_ASM=OFF \
    -DWITH_PROCPS=OFF
cmake --build "$build_dir" \
    --target pqvote-proof -j"$jobs"
cmake --build "$build_dir" \
    --target pqvote-fast-field-tests -j"$jobs"
ctest --test-dir "$build_dir" \
    --output-on-failure -R '^pqvote-fast-field$'
