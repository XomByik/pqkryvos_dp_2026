#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/test_full_protocol.sh
# Verzia: 0.2.0
# Datum: 14.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Realne Ligero testy, tri HTTPS uzly, namietka a overeny vysledok.
# Vyuzite zdroje:
# - PQKryvos: https://doi.org/10.56553/popets-2026-0164
# Podrobnosti: deps/project/docs/TESTING.md

set -euo pipefail
# Match the measured proof setting in test authorities and subprocesses.
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-4}"
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
artifacts="${1:-$root/build/pqkryvos-artifacts}"
work="$(mktemp -d "$root/build/protocol-e2e-XXXXXX")"
pids=()

# Ukoncujeme iba procesy spustene tymto testom, nie cudzie HTTPS sluzby.
cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

if [[ ! -e "$artifacts" ]]; then
    "$root/build/vote-setup" "$artifacts" 3
    bash "$root/deps/project/scripts/build_protocol.sh" "$artifacts"
    "$root/build/vote-setup" finalize "$artifacts"
fi
artifacts="$(realpath "$artifacts")"
for port in 8540 8541 8542; do
    if ss -ltn "sport = :$port" | tail -n +2 | grep -q .; then
        echo "Port $port is already in use; refusing to start tests." >&2
        exit 1
    fi
done

# Testove role dostanu iba vlastne dva tajne kluce. Stav je novy a oddeleny.
for node in 0 1 2; do
    mkdir "$work/node_$node"
    cp "$artifacts/private/node_$node/sign.sk" \
        "$artifacts/private/node_$node/kem.sk" "$work/node_$node/"
done
bash "$root/deps/project/scripts/generate_dev_certs.sh" "$work/tls"
"$root/build/protocol-tests" "$artifacts" "$work/fixtures" \
    | tee "$work/protocol-tests.log"

start_nodes() {
    for node in 0 1 2; do
        "$root/build/vote-node" "$artifacts" "$work/node_$node" \
            "$node" "$((8540 + node))" "$work/tls/server.pem" \
            "$work/tls/server-key.pem" >"$work/node_$node.log" 2>&1 &
        pids+=("$!")
    done
    for attempt in {1..120}; do
        if response="$($root/deps/project/scripts/pq_https_request.sh \
            "$work/tls/ca.pem" GET /v2/board)"; then
            if [[ "$response" == *"HTTP/1.1 200"* ]]; then
                return
            fi
        fi
        sleep 1
    done
    echo "HTTPS board did not start; diagnostics in $work" >&2
    exit 1
}

start_nodes
client=("$root/build/vote-client" "$artifacts")
"${client[@]}" cast "$work/tls/ca.pem" "$work/fixtures/ballot-001.json" \
    "$work/receipt-001.json"
"${client[@]}" cast "$work/tls/ca.pem" "$work/fixtures/ballot-001.json" \
    "$work/receipt-retry.json"

# Platny podpis a hlasovy dokaz nestacia pri zmene zavazku alebo reuse.
for name in ballot-bad-signature ballot-bad-commitment \
            ballot-reused-ciphertext; do
    code="$(
        "$root/deps/project/scripts/pq_https_request.sh" \
            "$work/tls/ca.pem" POST /v2/ballots \
            "$work/fixtures/$name.json" |
            sed -n '1s/.* \([0-9][0-9][0-9]\).*/\1/p'
    )"
    [[ "$code" == 422 ]] || {
        echo "Invalid ballot was not rejected: $name, HTTP $code" >&2
        exit 1
    }
done

"${client[@]}" cast "$work/tls/ca.pem" \
    "$work/fixtures/ballot-002-invalid.json" "$work/receipt-002.json"
printf '{}' > "$work/unauthorized-close.json"
code="$(
    "$root/deps/project/scripts/pq_https_request.sh" \
        "$work/tls/ca.pem" POST /v2/close \
        "$work/unauthorized-close.json" |
        sed -n '1s/.* \([0-9][0-9][0-9]\).*/\1/p'
)"
[[ "$code" == 422 ]]

/usr/bin/time -f '%e,%M' -o "$work/finish-time.csv" \
    "${client[@]}" finish "$work/tls/ca.pem" \
    "$artifacts/private/authority.sk" "$work/result.json"
"${client[@]}" verify "$work/result.json" | tee "$work/verification.json"
"${client[@]}" verify "$work/result.json" "$work/receipt-001.json" \
    >"$work/receipt-verification.json"
grep -q '"counted":true' "$work/receipt-verification.json"
grep -q '"accepted_count":1' "$work/verification.json"
grep -q '"excluded_count":1' "$work/verification.json"
grep -q '"winners":\[0,1,0\]' "$work/verification.json"

# Verejny zaznam nesmie obsahovat sukromne otvarania ani otvorene agregaty.
if grep -qE '"(randomness|share_sum|opening)":' "$work/result.json"; then
    echo "Private opening leaked in public result" >&2
    exit 1
fi

# Obnova zo sukromneho stavu musi zachovat nastenku, namietku a vysledok.
cleanup
pids=()
start_nodes
"${client[@]}" finish "$work/tls/ca.pem" \
    "$artifacts/private/authority.sk" "$work/result-retry.json"
cmp "$work/result.json" "$work/result-retry.json"
"${client[@]}" cast "$work/tls/ca.pem" "$work/fixtures/ballot-001.json" \
    "$work/receipt-after-close.json"
echo "Full PQKryvos HTTPS protocol passed; evidence: $work"
