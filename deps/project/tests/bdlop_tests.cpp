/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/tests/bdlop_tests.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Nezavisle priklady redukcie Phi_729 a homomorfnej agregacie.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/

#include "bdlop.h"

#include <iostream>
#include <stdexcept>

namespace {
/**
 * Vynutenie testovej podmienky aj v zostaveni Release bez assert.
 * @param value - Podmienka, ktora musi platit.
 * @param message - Popis chyby pri nesplneni podmienky.
 */
void check(bool value, const char *message) {
    if (!value)
        throw std::runtime_error(message);
}

/**
 * Nezavisle modularne nasobenie pre kontrolu produkcneho algoritmu.
 * @param a - Prvy kanonicky operand.
 * @param b - Druhy kanonicky operand.
 * @return Sucin vypocitany opakovanym zdvojnasobovanim modulo q.
 */
std::uint64_t reference_multiply(std::uint64_t a, std::uint64_t b) {
    std::uint64_t result = 0;
    while (b != 0) {
        if (b & 1)
            result = bdlop::add(result, a);
        a = bdlop::add(a, a);
        b >>= 1;
    }
    return result;
}

/**
 * Porovna rychly sucin s nezavislym algoritmom pre hranicne a nahodne vstupy.
 */
void test_modular_multiplication() {
    std::uint64_t state = 0x9e3779b97f4a7c15ULL;
    for (std::size_t i = 0; i < 128; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const auto a = state % bdlop::modulus;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const auto b = state % bdlop::modulus;
        check(bdlop::multiply_mod(a, b) == reference_multiply(a, b),
              "portable modular multiplication disagrees with reference");
    }
}

/**
 * Rucne odvodene suciny monomov rozlisuju Phi_729 od X^486 + 1.
 * X^486 = -X^243 - 1 a X^970 = X^241; hodnoty nie su vypocitane
 * druhou kopiou produkcneho algoritmu.
 */
void test_cyclotomic_reduction() {
    bdlop::Key key{};
    bdlop::Randomness randomness{};
    bdlop::Polynomial message{};
    key[0][0][485] = 1;
    randomness[0][1] = 1;
    auto commitment = bdlop::commit(key, message, randomness);
    for (std::size_t i = 0; i < bdlop::degree; ++i)
        check(commitment[0][i] == (i == 0 || i == 243 ? bdlop::modulus - 1 : 0),
              "wrong reduction of X^486");
    randomness[0][1] = 0;
    randomness[0][485] = 1;
    commitment = bdlop::commit(key, message, randomness);
    for (std::size_t i = 0; i < bdlop::degree; ++i)
        check(commitment[0][i] == (i == 241 ? 1 : 0),
              "wrong reduction of X^970");
}

/**
 * Tri plnoprahove podiely a tri zavazky musia dat rovnake otvaranie.
 *
 * Proces: Vytvori realne parametre a pre kazdu moznost spocita zavazky
 * podielov aj ich otvaracie udaje. Porovna agregovany zavazok s novym
 * vypoctom Com nad agregovanym otvaranim a skontroluje nulove doplnenie.
 */
void test_homomorphism() {
    const auto key = bdlop::generate_key();
    for (std::size_t choice = 0; choice < bdlop::choices; ++choice) {
        const auto shares = bdlop::split_vote(choice);
        bdlop::Polynomial message{};
        bdlop::Randomness randomness{};
        bdlop::Commitment sum{};
        for (const auto &share : shares) {
            const auto noise = bdlop::generate_randomness();
            bdlop::accumulate(sum, bdlop::commit(key, share, noise));
            for (std::size_t i = 0; i < bdlop::degree; ++i) {
                message[i] = bdlop::add(message[i], share[i]);
                for (std::size_t j = 0; j < bdlop::coins; ++j)
                    randomness[j][i] += noise[j][i];
            }
        }
        for (std::size_t i = 0; i < bdlop::degree; ++i)
            check(message[i] == (i == choice ? 1 : 0),
                  "shares do not reconstruct the padded one-hot vote");
        check(bdlop::commit(key, message, randomness) == sum,
              "BDLOP commitments are not additively homomorphic");
    }
}
} // namespace

/**
 * Spustenie hranic aritmetiky a nezavislych prikladov BDLOP.
 * @return 0 pri uspechu, 1 pri nesplnenej podmienke.
 */
int main() {
    try {
        check(bdlop::add(bdlop::modulus - 1, bdlop::modulus - 1) ==
                  bdlop::modulus - 2,
              "64-bit modular addition overflowed");
        check(bdlop::multiply_mod(3, 7) == 21,
              "small modular product is wrong");
        check(bdlop::multiply_mod(bdlop::modulus - 1,
                                  bdlop::modulus - 1) == 1,
              "Goldilocks boundary product is wrong");
        check(bdlop::multiply_mod(UINT64_MAX, UINT64_MAX) ==
                  0xfffffffc00000004ULL,
              "full-width modular product is wrong");
        check(bdlop::multiply_mod(2, 0x7fffffffffffffffULL) ==
                  0xfffffffdULL,
              "low limb above the modulus was not normalized");
        check(bdlop::multiply_mod(0x7fffffffffffffffULL, 4) ==
                  0x1fffffffaULL,
              "low-limb normalization lost the high-limb fold");
        test_modular_multiplication();
        check(bdlop::subtract(0, 1) == bdlop::modulus - 1,
              "wrong modular subtraction");
        test_cyclotomic_reduction();
        test_homomorphism();
        std::cout << "BDLOP arithmetic and aggregation checks passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
