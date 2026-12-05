#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: scripts/run_demo.sh
# Verzia: 0.3.0
# Datum: 05.12.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Terminalove hlasovanie s volbou skrytych alebo verejnych poctov.
# Vyuzite zdroje:
# - PQKryvos: https://doi.org/10.56553/popets-2026-0164
# Podrobnosti: docs/USAGE.md

set -euo pipefail
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-1}"
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "$root/build/demo-XXXXXX")"
pids=()

pq_https_get() {
    local ca="$1" path="$2"
    {
        printf 'GET %s HTTP/1.1\r\n' "$path"
        printf 'Host: localhost\r\nConnection: close\r\n'
        printf 'Content-Length: 0\r\n\r\n'
    } | openssl s_client -connect 127.0.0.1:8540 \
        -servername localhost -verify_hostname localhost \
        -verify_return_error -CAfile "$ca" \
        -tls1_3 -groups MLKEM768 -sigalgs mldsa65 -quiet 2>/dev/null
}

cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    if [[ "$work" == "$root/build/demo-"* ]]; then
        rm -rf "$work"
    fi
}
trap cleanup EXIT

mode="${TALLY_MODE:-}"
if [[ -z "$mode" ]]; then
    if [[ -t 0 ]]; then
        echo "=== PQKryvos Terminal Voting Demo ==="
        echo "Select result tally mode:"
        echo "  1) Hide candidate vote counts (tally-hiding)"
        echo "  2) Show exact candidate vote counts (public tally)"
        printf "Choice [1/2, default 1]: "
        read -r reply
        case "$reply" in
            2|public) mode="public" ;;
            ""|1|hidden) mode="hidden" ;;
            *)
                echo "Invalid tally mode selection: $reply" >&2
                exit 2
                ;;
        esac
    else
        mode="hidden"
    fi
fi

if [[ "$mode" != "hidden" && "$mode" != "public" ]]; then
    echo "Unsupported TALLY_MODE: $mode (use hidden or public)" >&2
    exit 2
fi

choices=("1" "1" "0")
if [[ -t 0 && -z "${DEMO_CHOICES:-}" ]]; then
    echo "Enter vote choices for 3 voters (candidate 0, 1, or 2):"
    for idx in 0 1 2; do
        voter_num=$((idx + 1))
        printf "  voter-00%d choice [default %s]: " \
            "$voter_num" "${choices[$idx]}"
        read -r pick
        if [[ -n "$pick" ]]; then
            choices[$idx]="$pick"
        fi
    done
elif [[ -n "${DEMO_CHOICES:-}" ]]; then
    IFS=',' read -r -a choices <<< "$DEMO_CHOICES"
fi

if [[ "${#choices[@]}" -ne 3 ]]; then
    echo "Exactly 3 choices are required." >&2
    exit 2
fi
for c in "${choices[@]}"; do
    if [[ "$c" != "0" && "$c" != "1" && "$c" != "2" ]]; then
        echo "Invalid candidate index: $c (must be 0, 1, or 2)" >&2
        exit 2
    fi
done

for port in 8540 8541 8542; do
    if ss -ltn "sport = :$port" | tail -n +2 | grep -q .; then
        echo "Port $port is already in use; stop existing nodes first." >&2
        exit 1
    fi
done

artifacts="$work/artifacts"
echo "Preparing setup and compiling circuits (tally_mode=$mode)..."
"$root/build/vote-setup" "$artifacts" 3 "$mode"
bash "$root/scripts/build_protocol.sh" "$artifacts"
"$root/build/vote-setup" finalize "$artifacts"
bash "$root/scripts/generate_dev_certs.sh" "$work/tls"

for node in 0 1 2; do
    mkdir -p "$work/node_$node"
    cp "$artifacts/private/node_$node/sign.sk" \
        "$artifacts/private/node_$node/kem.sk" "$work/node_$node/"
    "$root/build/vote-node" "$artifacts" "$work/node_$node" \
        "$node" "$((8540 + node))" "$work/tls/server.pem" \
        "$work/tls/server-key.pem" >"$work/node_$node.log" 2>&1 &
    pids+=("$!")
done

ready=0
for _ in {1..120}; do
    if response="$(pq_https_get "$work/tls/ca.pem" /v2/board)"; then
        if [[ "$response" == *"HTTP/1.1 200"* ]]; then
            ready=1
            break
        fi
    fi
    sleep 1
done
[[ "$ready" -eq 1 ]] || {
    echo "HTTPS bulletin board did not start." >&2
    exit 1
}

client=("$root/build/vote-client" "$artifacts")
for idx in 0 1 2; do
    voter="$(printf "voter-%03d" "$((idx + 1))")"
    echo "Casting ballot for $voter -> candidate ${choices[$idx]}..."
    "${client[@]}" create-cast "$voter" \
        "$artifacts/private/voters/$voter.sk" "${choices[$idx]}" \
        "$work/$voter-ballot.json" "$work/tls/ca.pem" \
        "$work/$voter-receipt.json"
done

echo "Closing election and generating tally proof..."
"${client[@]}" finish "$work/tls/ca.pem" \
    "$artifacts/private/authority.sk" "$work/result.json" \
    >"$work/finish.json"

"${client[@]}" verify "$work/result.json" "$work/voter-001-receipt.json" \
    >"$work/verify.json"

grep -q "\"tally_mode\":\"$mode\"" "$work/verify.json"
grep -q '"accepted_count":3' "$work/verify.json"
grep -q '"counted":true' "$work/verify.json"
if [[ "$mode" == "public" ]]; then
    grep -q '"counts":\[' "$work/verify.json"
else
    if grep -q '"counts":' "$work/result.json"; then
        echo "Unexpected public counts found in hidden tally mode." >&2
        exit 1
    fi
fi

echo "Verified result JSON: $(cat "$work/verify.json")"
echo "Demo passed cleanly (tally_mode=$mode)."
