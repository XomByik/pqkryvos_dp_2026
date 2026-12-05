/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/include/mlkem_relation.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Polynomicke vztahy ML-KEM-768 pre dokaz spravneho otvorenia.
 * Vyuzite zdroje:
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_MLKEM_RELATION_H
#define PQVOTE_MLKEM_RELATION_H

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace mlkem {
constexpr int modulus = 3329;               // Modul ML-KEM, odlisny od BDLOP.
constexpr std::size_t degree = 256;         // Stupen prstenca X^256 + 1.
constexpr std::size_t dimension = 3;        // Parametr k pre ML-KEM-768.
using Polynomial = std::array<int, degree>; // Normalne cele koeficienty.
using Vector = std::array<Polynomial, dimension>; // Tri polynomy.

/** Verejne parametre vo vstupnej, nie NTT reprezentacii. */
struct PublicRelation {
    std::array<Vector, dimension> matrix; // A z verejneho semena rho.
    Vector value; // t = A*s + e mod 3329 z verejneho kluca.
};

/** Sukromne kratke koeficienty, ktore nikdy nepatria na nastenku. */
struct SecretRelation {
    Vector secret;       // s, centrovane koeficienty v rozsahu [-2,2].
    Vector error;        // e, rovnaky rozsah, odvodeny z t - A*s.
    Vector key_quotient; // (A*s + e - t) / 3329, cela hodnota.
};

/** Verejne dekomprimovane casti K-PKE sifroveho textu. */
struct CipherRelation {
    Vector u;     // Tri polynomy dekomprimovane z 10-bitovych hodnot.
    Polynomial v; // Jeden polynom zo 4-bitovych hodnot.
};

/** Privatne pomocne hodnoty dekompozicie pri dekriptovani. */
struct DecryptionRelation {
    Polynomial residue;  // (v - u*s) mod 3329, rozsah [0,3328].
    Polynomial quotient; // (v - u*s - residue) / 3329.
    std::string message; // Dekodovane m, presne 32 binarnych bajtov.
};

/**
 * Rozvinutie verejneho kluca podla ByteDecode a SampleNTT z FIPS 203.
 * @param public_key - Kanonicky binarny kluc dlzky 1184 bajtov.
 * @return A a t po matematicky presnej inverznej NTT.
 * Vynimky: Neplatna dlzka alebo koeficient >=3329.
 */
PublicRelation public_relation(std::string_view public_key);

/**
 * Obnovenie kratkeho s a e, kontrola vazby na konkretny verejny kluc.
 * @param public_values - Vysledok public_relation pre tento kluc.
 * @param secret_key - Binarna dk ML-KEM-768 dlzky 2400 bajtov.
 * @return Sukromne koeficienty a cele podiely pre dokaz.
 * Vynimky: Nespravna dlzka alebo nekonzistentne kratke koeficienty.
 */
SecretRelation secret_relation(const PublicRelation &public_values,
                               std::string_view secret_key);

/**
 * ByteDecode a Decompress pre sifrovy text ML-KEM-768.
 * @param ciphertext - Presne 1088 binarnych bajtov.
 * @return Verejne polynomy u a v v rozsahu [0,3328].
 * Vynimky: Nespravna dlzka sifroveho textu.
 */
CipherRelation cipher_relation(std::string_view ciphertext);

/**
 * Vypocet v - u*s a kompresie na m podla K-PKE.Decrypt.
 * @param secret - Kratky sukromny kluc, nie cely dekapsulacny kluc.
 * @param ciphertext - Verejne dekomprimovane u a v.
 * @return m a sukromne podiely urcene pre R1CS.
 * Poznamka: FO reencrypt a GCM tag sa overuju samostatne verejne.
 */
DecryptionRelation decrypt_relation(const SecretRelation &secret,
                                    const CipherRelation &ciphertext);
} // namespace mlkem
#endif
