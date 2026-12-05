#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/test_parliamentary_election.sh
# Verzia: 0.1.0
# Datum: 15.11.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: End-to-end kontrola hlasu, preferencii a vysledku NR SR.
# Vyuzite zdroje:
# - PQKryvos: https://doi.org/10.56553/popets-2026-0164
# - Slov-Lex: legal source linked in deps/project/docs/TEST_DATA.md
# Podrobnosti: deps/project/docs/TEST_DATA.md

set -euo pipefail
# Match the measured demo setting for proof creation and node verification.
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-4}"
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
if [[ $# != 0 && $# != 2 ]]; then
    echo "usage: $0 [artifacts tls]" >&2
    exit 2
fi
work="$(mktemp -d "$root/build/parliamentary-test-XXXXXX")"
pids=()

# Stop only nodes started by this test and remove only its temporary folder.
cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    if [[ "$work" == "$root/build/parliamentary-test-"* ]]; then
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT

for program in vote-node vote-client vote-setup; do
    if [[ ! -x "$root/build/$program" ]]; then
        echo "Missing build/$program; build the project first." >&2
        exit 1
    fi
done
if [[ $# == 0 ]]; then
    artifacts="$work/artifacts"
    tls="$work/tls"
    "$root/build/vote-setup" "$artifacts" 10 parliament
    bash "$root/deps/project/scripts/build_protocol.sh" "$artifacts"
    "$root/build/vote-setup" finalize "$artifacts"
    bash "$root/deps/project/scripts/generate_dev_certs.sh" "$tls"
else
    artifacts="$1"
    tls="$2"
fi
if [[ ! -f "$artifacts/setup.json" || ! -f "$tls/ca.pem" ]]; then
    echo "Generate the parliamentary demo data first." >&2
    exit 1
fi

if "$root/build/vote-client" "$artifacts" create voter-001 \
    "$artifacts/private/voters/voter-001.sk" --parliament 2 \
    "0,1,2,3,4" "$work/invalid-ballot.json" >/dev/null 2>&1; then
    echo "The client accepted more than four preferences." >&2
    exit 1
fi

for port in 8540 8541 8542; do
    if ss -Hltn "sport = :$port" | grep -q .; then
        echo "Port $port is already in use; refusing to start tests." >&2
        exit 1
    fi
done

for node in 0 1 2; do
    mkdir "$work/node_$node"
    cp "$artifacts/private/node_$node/sign.sk" \
        "$artifacts/private/node_$node/kem.sk" "$work/node_$node/"
    "$root/build/vote-node" "$artifacts" "$work/node_$node" "$node" \
        "$((8540 + node))" "$tls/server.pem" "$tls/server-key.pem" \
        >"$work/node_$node.log" 2>&1 &
    pids+=("$!")
done

ready=0
for attempt in {1..60}; do
    if response="$($root/deps/project/scripts/pq_https_request.sh \
        "$tls/ca.pem" GET /v2/board)"; then
        if [[ "$response" == *"HTTP/1.1 200"* ]]; then
            ready=1
            break
        fi
    fi
    sleep 0.5
done
if [[ "$ready" != 1 ]]; then
    echo "Test authorities did not start; startup output follows:" >&2
    for log in "$work"/node_*.log; do
        if [[ -f "$log" ]]; then
            echo "--- $log ---" >&2
            cat "$log" >&2
        fi
    done
    exit 1
fi

for voter in 001 002; do
    started=$(date +%s%N)
    "$root/build/vote-client" "$artifacts" create "voter-$voter" \
        "$artifacts/private/voters/voter-$voter.sk" --parliament 2 \
        "0,3,149" "$work/ballot-$voter.json.zst"
    created=$(date +%s%N)
    "$root/build/vote-client" "$artifacts" cast "$tls/ca.pem" \
        "$work/ballot-$voter.json.zst" "$work/receipt-$voter.json"
    finished=$(date +%s%N)
    awk -v voter="$voter" -v start="$started" -v create="$created" \
        -v end="$finished" 'BEGIN {
            printf "voter-%s proof generation: %.3f s\n", voter, \
                   (create - start) / 1000000000
            printf "voter-%s network delivery: %.3f s\n", voter, \
                   (end - create) / 1000000000
            printf "voter-%s total delivery: %.3f s\n", voter, \
                   (end - start) / 1000000000
        }'
done

helper="$root/deps/project/scripts/pq_https_request.sh"
bash "$helper" "$tls/ca.pem" GET /v2/board >"$work/board.http"
PQVOTE_ACCEPT_ZSTD=1 bash "$helper" "$tls/ca.pem" GET /v2/board \
    >"$work/board-zstd.http"
if ! awk '
    /^\r$/ { exit }
    tolower($0) ~ /^content-encoding: zstd\r$/ { found=1 }
    END { exit !found }
' "$work/board-zstd.http"; then
    echo "The board did not negotiate zstd." >&2
    exit 1
fi
printf 'Board HTTP sizes: plain %s B, zstd %s B\n' \
    "$(wc -c <"$work/board.http")" "$(wc -c <"$work/board-zstd.http")"

"$root/build/vote-client" "$artifacts" finish "$tls/ca.pem" \
    "$artifacts/private/authority.sk" "$work/result.json.zst" \
    >"$work/finish.log"
"$root/build/vote-client" "$artifacts" verify "$work/result.json.zst" \
    >"$work/verified.json"
if ! jq -e '
    .verified == true and
    .accepted_count == 2 and
    .party_votes == [0, 0, 2, 0, 0] and
    .preference_votes[2][0] == 2 and
    .preference_votes[2][3] == 2 and
    .preference_votes[2][149] == 2 and
    .seat_allocation[2] == 150 and
    (.elected_candidates[2] | index(149) != null)
' "$work/verified.json" >/dev/null; then
    echo "Verified tally did not match the two test ballots." >&2
    exit 1
fi
echo "Parliamentary HTTPS election, preference tally and result passed."
