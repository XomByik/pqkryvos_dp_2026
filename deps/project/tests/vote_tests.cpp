/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/tests/vote_tests.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Jednotkove kontroly podpisov a
 * autentifikovanych obalok s negativnymi vstupmi.
 *
 * Vyuzite zdroje:
 * - liboqs: https://github.com/open-quantum-safe/liboqs
 * - OpenSSL: https://docs.openssl.org/3.3/
 * - HKDF: https://www.rfc-editor.org/rfc/rfc5869
 *
 * Podrobnosti: deps/project/docs/IMPLEMENTATION.md
 **********************************************************************/

#include "crypto.h"
#include "vote_types.h"
#include "pqkryvos.h"

#include <iostream>
#include <fstream>
#include <stdexcept>
#include <limits>

namespace {
/**
 * Vyhodnotenie podmienky testu.
 *
 * Popis: Neuspech vyvola vynimku; hlavny program potom vrati kod 1.
 *
 * Parametre:
 * @param condition - Ocakavana podmienka.
 * @param message - Popis chyby.
 */
void check(bool condition, const char *message) {
    if (!condition)
        throw std::runtime_error(message);
}
/**
 * Pozitivne a negativne kontroly podpisu.
 *
 * Popis: Povodna sprava prejde; zmenena sprava a jeden bit podpisu sa
 * odmietnu.
 */
void test_signature() {
    auto keys = crypto::generate_mldsa65();
    const std::string message = "PQKRYVOS-2|test-voter|ballot-1";
    auto signature = crypto::sign_ml_dsa65(keys.secret_key, message);
    check(crypto::verify_ml_dsa65(keys.public_key, message, signature),
          "valid ML-DSA-65 signature was rejected");
    check(!crypto::verify_ml_dsa65(keys.public_key, message + "x", signature),
          "signature verified for a modified message");
    signature[0] ^= 1;
    check(!crypto::verify_ml_dsa65(keys.public_key, message, signature),
          "modified ML-DSA-65 signature was accepted");
    crypto::clear_secret(keys.secret_key);
}
/**
 * Kontrola obalky a autentifikacneho tagu.
 *
 * Popis: Povodny obsah sa obnovi; zmena AAD alebo tagu musi vyvolat
 * vynimku.
 */
void test_envelope() {
    auto keys = crypto::generate_mlkem768();
    const std::string plaintext = "private opening";
    const std::string aad = "election|voter|ballot|authority-1";
    auto sealed = crypto::seal_ml_kem768(keys.public_key, plaintext, aad);
    check(crypto::open_ml_kem768(keys.secret_key, sealed, aad) == plaintext,
          "valid ML-KEM-768 envelope did not open");
    bool wrong_aad_rejected = false;
    try {
        (void)crypto::open_ml_kem768(keys.secret_key, sealed, aad + "x");
    } catch (const std::exception &) {
        wrong_aad_rejected = true;
    }
    check(wrong_aad_rejected, "envelope accepted a different election context");
    sealed.tag[0] ^= 1;
    bool tamper_rejected = false;
    try {
        (void)crypto::open_ml_kem768(keys.secret_key, sealed, aad);
    } catch (const std::exception &) {
        tamper_rejected = true;
    }
    check(tamper_rejected, "tampered AES-GCM tag was accepted");
    crypto::clear_secret(keys.secret_key);
}
/**
 * Neplatne velke unsigned cislo sa nesmie pretypovat na ternarne -1.
 * Skuska rozlisuje platne cele koeficienty od preteceneho aliasu.
 */
void test_opening_integer_bounds() {
    pqkryvos::Opening opening;
    opening.randomness[0][0] = -1;
    auto encoded = pqkryvos::encode_opening(opening);
    check(pqkryvos::decode_opening(encoded, 1).randomness[0][0] == -1,
          "valid centered negative randomness rejected");
    encoded["randomness"][0][0] = std::uint64_t(1);
    check(pqkryvos::decode_opening(encoded, 1).randomness[0][0] == 1,
          "valid unsigned positive randomness rejected");
    encoded["randomness"][0][0] = std::numeric_limits<std::uint64_t>::max();
    bool rejected = false;
    try {
        pqkryvos::decode_opening(encoded, 1);
    } catch (const std::runtime_error &error) {
        rejected =
            std::string(error.what()) == "opening randomness exceeds bound";
    }
    check(rejected, "uint64 overflow alias accepted as short randomness");
}

/** Overi navrat JSON a odmietnutie prekroceneho limitu a privesku. */
void test_compressed_json() {
    const auto path = std::filesystem::temp_directory_path() /
                      ("pqvote-test-" + vote::random_id() + ".json.zst");
    const pqkryvos::Json original = {{"data", std::string(4096, 'a')}};
    try {
        pqkryvos::write_json(path, original);
        check(pqkryvos::read_json(path) == original,
              "compressed JSON did not restore the original object");
        check(std::filesystem::file_size(path) < 128,
              "test frame unexpectedly exceeds 128 bytes");
        bool rejected = false;
        try {
            pqkryvos::read_json(path, 128);
        } catch (const std::runtime_error &) {
            rejected = true;
        }
        check(rejected, "decoded JSON bypassed the size limit");

        std::ofstream(path, std::ios::binary | std::ios::app).put('x');
        rejected = false;
        try {
            pqkryvos::read_json(path);
        } catch (const std::runtime_error &) {
            rejected = true;
        }
        check(rejected, "compressed JSON accepted trailing bytes");
    } catch (...) {
        std::filesystem::remove(path);
        throw;
    }
    std::filesystem::remove(path);
}
} // namespace

/**
 * Spustenie jednotkovych kontrol jadra.
 *
 * Popis: Vykona kontroly podpisu a obalky a vypise vysledok.
 *
 * Navratova hodnota:
 * @return 0 pri uspechu, 1 pri chybe.
 */
int main() {
    try {
        test_signature();
        test_envelope();
        test_opening_integer_bounds();
        test_compressed_json();
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    }
    std::cout << "ML-DSA and ML-KEM/AES-GCM checks passed.\n";
}
