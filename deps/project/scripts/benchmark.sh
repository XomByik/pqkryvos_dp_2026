#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/benchmark.sh
# Verzia: 0.2.0
# Datum: 14.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Meranie realnych dokazov uplneho protokolu s funkcnymi kontrolami.
# Vyuzite zdroje:
# - GNU time: https://www.gnu.org/software/time/
# Podrobnosti: deps/project/docs/PERFORMANCE.md

set -euo pipefail
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
openssl="${PQVOTE_OPENSSL:-${OPENSSL_ROOT_DIR:+$OPENSSL_ROOT_DIR/bin/}openssl}"
artifacts="${1:-$root/build/pqkryvos-artifacts}"
output="${2:-$(mktemp -d "$root/build/protocol-benchmark-XXXXXX")}"
mkdir -p "$output"

# Kazdy zaznam obsahuje realne dokazy, nie predpripravene casove odhady.
{
    date -u '+UTC %Y-%m-%dT%H:%M:%SZ'
    uname -a
    g++ --version | head -n 1
    cmake --version | head -n 1
    "$openssl" version
    lscpu
    free -h
} >"$output/environment.txt"
/usr/bin/time -f 'total_seconds,%e\nclient_max_rss_kib,%M' \
    -o "$output/process.csv" \
    "$root/build/protocol-tests" "$artifacts" "$output" \
    | tee "$output/validation.log"
echo "Protocol timings and validation evidence: $output"
