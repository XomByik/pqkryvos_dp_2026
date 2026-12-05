/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/src/vote_types.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Kodovanie binarnych udajov a nahodne identifikatory hlasov.
 *
 * Vyuzite zdroje:
 * - liboqs: https://github.com/open-quantum-safe/liboqs
 * - OpenSSL: https://docs.openssl.org/3.3/
 * - HKDF: https://www.rfc-editor.org/rfc/rfc5869
 *
 * Podrobnosti: deps/project/docs/IMPLEMENTATION.md
 **********************************************************************/

#include "vote_types.h"
#include <array>

#include <openssl/rand.h>
#include <stdexcept>

namespace vote {
/**
 * Kodovanie bajtov na maly hexadecimalny zapis.
 *
 * Popis: Kazdy vstupny bajt prevedie na dvojicu znakov 0..9 a a..f.
 *
 * Parametre:
 * @param bytes - Binarne vstupne udaje.
 *
 * Navratova hodnota:
 * @return Text dlzky dvojnasobku vstupu.
 */
std::string hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out(bytes.size() * 2, '\0');
    for (size_t i = 0; i < bytes.size(); ++i) {
        const auto b = static_cast<unsigned char>(bytes[i]);
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 15];
    }
    return out;
}

/**
 * Dekodovanie hexadecimalneho retazca.
 *
 * Popis: Odmietne neparnu dlzku a znaky mimo 0..9, a..f alebo A..F.
 *
 * Parametre:
 * @param text - Hexadecimalny zapis.
 *
 * Navratova hodnota:
 * @return Binarny obsah alebo vynimka.
 */
std::string unhex(std::string_view text) {
    if (text.size() % 2)
        throw std::runtime_error("invalid hex value");
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::string out(text.size() / 2, '\0');
    for (size_t i = 0; i < out.size(); ++i) {
        const auto hi = digit(text[2 * i]), lo = digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            throw std::runtime_error("invalid hex value");
        out[i] = static_cast<char>((hi << 4) | lo);
    }
    return out;
}

/**
 * Nahodny identifikator hlasu.
 *
 * Popis: Vytvori 16 nahodnych bajtov cez RAND_bytes a prevedie ich na
 * hex.
 *
 * Navratova hodnota:
 * @return 32 malych hexadecimalnych znakov.
 */
std::string random_id() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("random ballot id generation failed");
    return hex({reinterpret_cast<const char *>(bytes.data()), bytes.size()});
}
} // namespace vote
