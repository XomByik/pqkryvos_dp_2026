#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# Subor: deps/project/scripts/test_fft_grouped.sh
# Verzia: 0.3.0
# Datum: 15.11.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Porovnanie transformacii Circom nad polom Goldilocks.
# Vyuzite zdroje: https://docs.circom.io/
# Podrobnosti: deps/project/docs/TESTING.md
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
circom="${CIRCOM:-$HOME/.cargo/bin/circom}"
mkdir -p "$root/build"
work="$(mktemp -d "$root/build/fft-comparison-XXXXXX")"
cleanup() {
    if [[ "$work" == "$root/build/fft-comparison-"* ]]; then
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT
"$circom" "$root/deps/project/tests/fft_equivalence.circom" --wasm --O0 \
    --prime goldilocks -o "$work" >/dev/null

# Mix zero, field-boundary and deterministic values without test secrets.
for seed in 1 2 3; do
    {
        printf '{"data":['
        for ((i=0; i<1024; i++)); do
            if ((i)); then printf ','; fi
            if ((i % 5 == 0)); then
                printf '"18446744069414584320"'
            else
                printf '"%s"' "$(((i * 7919 + seed * 104729) % 1000003))"
            fi
        done
        printf ']}'
    } > "$work/input.json"
    node "$work/fft_equivalence_js/generate_witness.js" \
        "$work/fft_equivalence_js/fft_equivalence.wasm" \
        "$work/input.json" "$work/output.wtns"
done
echo 'Grouped and original FFT outputs match for all test vectors.'
