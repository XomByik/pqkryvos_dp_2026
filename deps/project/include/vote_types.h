/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/include/vote_types.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Binarne kodovanie a nahodne identifikatory hlasov a volieb.
 * Vyuzite zdroje:
 * - OpenSSL RAND: https://docs.openssl.org/3.3/man3/RAND_bytes/
 * Podrobnosti: deps/project/docs/IMPLEMENTATION.md
 **********************************************************************/
#ifndef PQVOTE_VOTE_TYPES_H
#define PQVOTE_VOTE_TYPES_H
#include <string>
#include <string_view>

namespace vote {
/**
 * Kodovanie binarnych bajtov na maly hexadecimalny zapis.
 * @param bytes - Bajty vratane pripadnych nulovych hodnot.
 * @return Dva znaky 0..9 alebo a..f na kazdy vstupny bajt.
 */
std::string hex(std::string_view bytes);

/**
 * Prevod hexadecimalneho zapisu na binarne bajty bez straty nul.
 * @param text - Parny pocet znakov 0..9, a..f alebo A..F.
 * @return Vlastneny obsah dlzky text.size() / 2.
 * Vynimky: std::runtime_error pri neparnej dlzke alebo neplatnom znaku.
 * Kanonicke male hex znaky protokolu kontroluje jeho vlastny parser.
 */
std::string unhex(std::string_view text);

/**
 * Identifikator volieb alebo hlasu z kryptografickej nahodnosti.
 * @return 32 malych hex znakov reprezentujucich 16 nahodnych bajtov.
 * Vynimky: std::runtime_error pri zlyhani RAND_bytes.
 * Identifikator je verejny; nenahradza podpis ani otvaraciu nahodnost.
 */
std::string random_id();
} // namespace vote
#endif
