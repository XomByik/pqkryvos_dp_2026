#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/build_protocol.sh
# Verzia: 0.2.0
# Datum: 14.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Zostavenie R1CS a symbolov pre konkretne verejne parametre.
# Vyuzite zdroje:
# - Circom: https://docs.circom.io/
# Podrobnosti: deps/project/docs/PQKRYVOS.md

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
artifacts="$(realpath "${1:?provide an artifact directory}")"
circom="${CIRCOM:-circom}"
if [[ "$circom" == circom ]] && ! command -v circom >/dev/null 2>&1 &&
   [[ -x "$HOME/.cargo/bin/circom" ]]; then
    circom="$HOME/.cargo/bin/circom"
fi
library="$root/deps/pqkryvos/circom/circuits/libs/node_modules"

# Optimalizacia obvodu hlasu zmensuje dokaz; ostatne obvody ponechavame O0,
# pretoze ich pomocne hodnoty riesi nativny generator cez pomenovane vodice.
for name in ballot result dec_0 dec_1 dec_2; do
    optimization=O0
    if [[ "$name" == ballot ]]; then
        optimization=O1
    fi
    "$circom" "$artifacts/$name.circom" \
        --r1cs --json --sym "--$optimization" --prime goldilocks \
        -l "$library" -o "$artifacts" \
        >"$artifacts/$name.log" 2>&1 || {
        cat "$artifacts/$name.log" >&2
        exit 1
    }
    # Circom vypise pocty obmedzeni iba pri generovani binarneho R1CS.
    # Ligero nacita JSON, symboly a log, preto binarny subor vymazeme.
    rm -- "$artifacts/$name.r1cs"
    tail -n 7 "$artifacts/$name.log"
done
