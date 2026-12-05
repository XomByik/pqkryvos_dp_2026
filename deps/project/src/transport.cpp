/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/src/transport.cpp
 * Verzia: 0.1.0
 * Datum: 15.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: TLS politika transportu. Povoluje iba TLS 1.3, ML-KEM-768
 * dohodu kluca a ML-DSA-65 podpisy certifikatov a handshake-u.
 *
 * Vyuzite zdroje:
 * - OpenSSL: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups/
 * - OpenSSL: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_sigalgs/
 *
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 ************************************************************************/

#include "crypto.h"

#include <openssl/ssl.h>
#include <stdexcept>

namespace crypto {

void configure_post_quantum_tls(struct ssl_ctx_st *context) {
    auto *ssl_context = context;
    if (!ssl_context ||
        SSL_CTX_set_min_proto_version(ssl_context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ssl_context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ssl_context, "MLKEM768") != 1 ||
        SSL_CTX_set1_sigalgs_list(ssl_context, "mldsa65") != 1)
        throw std::runtime_error("post-quantum TLS 1.3 is unavailable");
}

} // namespace crypto
