/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/tests/mlkem_relation_tests.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Porovnanie skalarneho K-PKE vztahu so skutocnym liboqs.
 * Vyuzite zdroje:
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 * Podrobnosti: deps/project/docs/TESTING.md
 **********************************************************************/
#include "crypto.h"
#include "mlkem_relation.h"

#include <iostream>
#include <stdexcept>

/**
 * Tri nezavisle kluce a obalky testuju NTT, FO opakovanie a GCM.
 * Chybny m ani modifikovany ciphertext nesmie otvorit spravu.
 * @return 0 pri zhode s liboqs, 1 pri nezhode.
 */
int main() {
    try {
        for (int sample = 0; sample < 3; ++sample) {
            auto keys = crypto::generate_mlkem768();
            const auto public_values = mlkem::public_relation(keys.public_key);
            const auto secret =
                mlkem::secret_relation(public_values, keys.secret_key);
            auto envelope = crypto::seal_ml_kem768(
                keys.public_key, "opening", "election context");
            const auto decoded = mlkem::decrypt_relation(
                secret, mlkem::cipher_relation(envelope.kem_ciphertext));
            const auto plain = crypto::open_disclosed_mlkem768(
                keys.public_key, envelope, "election context", decoded.message);
            if (!plain || *plain != "opening")
                throw std::runtime_error("native K-PKE does not match liboqs");
            auto wrong_message = decoded.message;
            wrong_message[0] ^= 1;
            if (crypto::open_disclosed_mlkem768(keys.public_key,
                                                envelope,
                                                "election context",
                                                wrong_message))
                throw std::runtime_error("wrong K-PKE message was accepted");
            envelope.tag[0] ^= 1;
            if (crypto::open_disclosed_mlkem768(keys.public_key,
                                                envelope,
                                                "election context",
                                                decoded.message))
                throw std::runtime_error("wrong GCM tag was accepted");
            envelope.kem_ciphertext[0] ^= 1;
            const auto damaged = mlkem::decrypt_relation(
                secret, mlkem::cipher_relation(envelope.kem_ciphertext));
            if (crypto::open_disclosed_mlkem768(keys.public_key,
                                                envelope,
                                                "election context",
                                                damaged.message))
                throw std::runtime_error("wrong FO ciphertext was accepted");
            crypto::clear_secret(keys.secret_key);
        }
        std::cout << "ML-KEM key, decryption and FO/GCM checks passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
