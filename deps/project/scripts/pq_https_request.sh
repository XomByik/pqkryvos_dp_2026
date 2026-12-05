#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/pq_https_request.sh
# Verzia: 0.1.0
# Datum: 15.11.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Testovacia HTTPS poziadavka s vynutenym PQ TLS 1.3.
# Vyuzite zdroje: OpenSSL 3.5, ML-KEM-768, ML-DSA-65
# Podrobnosti: deps/project/docs/TESTING.md

set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
    echo "usage: pq_https_request.sh <ca.pem> <method> <path> [body.json]" >&2
    exit 2
fi

ca=$1
method=$2
path=$3
body=${4:-}
length=0
openssl="${PQVOTE_OPENSSL:-${OPENSSL_ROOT_DIR:+$OPENSSL_ROOT_DIR/bin/}openssl}"

if [[ -n "$body" ]]; then
    length=$(wc -c < "$body" | tr -d '[:space:]')
fi

{
    printf '%s %s HTTP/1.1\r\n' "$method" "$path"
    printf 'Host: localhost\r\nConnection: close\r\n'
    if [[ "${PQVOTE_ACCEPT_ZSTD:-0}" == 1 ]]; then
        printf 'Accept-Encoding: zstd\r\n'
    fi
    if [[ -n "$body" ]]; then
        printf 'Content-Type: application/json\r\n'
    fi
    printf 'Content-Length: %s\r\n\r\n' "$length"
    if [[ -n "$body" ]]; then
        cat "$body"
    fi
} | "$openssl" s_client \
    -connect 127.0.0.1:8540 \
    -servername localhost \
    -verify_hostname localhost \
    -verify_return_error \
    -CAfile "$ca" \
    -tls1_3 \
    -groups MLKEM768 \
    -sigalgs mldsa65 \
    -quiet 2>/dev/null
