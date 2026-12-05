#!/usr/bin/env bash
# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/scripts/generate_dev_certs.sh
# Verzia: 0.1.0
# Datum: 13.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: Vytvorenie lokalnej CA a serveroveho certifikatu pre localhost
# a 127.0.0.1. Existujuce kluce sa neprepisuju.
#
# Vyuzite zdroje:
# - liboqs: https://github.com/open-quantum-safe/liboqs
# - OpenSSL: https://docs.openssl.org/3.5/
# - HKDF: https://www.rfc-editor.org/rfc/rfc5869
#
# Podrobnosti: deps/project/docs/IMPLEMENTATION.md

set -euo pipefail

umask 077
# Verejna CA a sukromne kluce patria do ignorovaneho lokalneho priecinka.
out=${1:-certs/dev}
openssl="${PQVOTE_OPENSSL:-${OPENSSL_ROOT_DIR:+$OPENSSL_ROOT_DIR/bin/}openssl}"
mkdir -p "$out"
if [[ -e "$out/ca-key.pem" || -e "$out/server-key.pem" ||
      -e "$out/ca.pem" || -e "$out/server.pem" ]]; then
    echo "Certificate files already exist in $out;" \
        "refusing to replace them." >&2
    exit 1
fi

# Pri chybe generovania zostanu cielove kluce neprepisane.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$openssl" genpkey -algorithm ML-DSA-65 -out "$tmp/ca-key.pem"
"$openssl" req -x509 -new -key "$tmp/ca-key.pem" -days 3650 \
    -subj "/CN=PQVote Local Development CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$tmp/ca.pem"

# SAN dovoluje iba lokalne adresy; certifikat nie je verejna internetova CA.
"$openssl" genpkey -algorithm ML-DSA-65 -out "$tmp/server-key.pem"
"$openssl" req -new -key "$tmp/server-key.pem" -subj "/CN=localhost" \
    -out "$tmp/server.csr"
printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost,IP:127.0.0.1' > "$tmp/server.ext"
"$openssl" x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.pem" \
    -CAkey "$tmp/ca-key.pem" \
    -CAcreateserial -out "$tmp/server.pem" -days 397 \
    -extfile "$tmp/server.ext"
mv "$tmp/ca-key.pem" "$tmp/ca.pem" \
    "$tmp/server-key.pem" "$tmp/server.pem" "$out/"

echo "Created local CA and localhost server certificate in $out"
echo "Set PQVOTE_CA_CERT to $out/ca.pem before running the client."
