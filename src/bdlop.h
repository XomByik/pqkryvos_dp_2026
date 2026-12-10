/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/bdlop.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: BDLOP zavazky nad Goldilocks a Phi_729 podla PQKryvos.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 **********************************************************************/

#ifndef PQVOTE_BDLOP_H
#define PQVOTE_BDLOP_H

#include <array>
#include <cstdint>
#include <vector>

namespace bdlop {
constexpr std::uint64_t modulus = 18446744069414584321ULL; // Goldilocks.
constexpr std::size_t degree = 486;    // Stupen Phi_729 = X^486 + X^243 + 1.
constexpr std::size_t dimension = 6;   // Parameter d podla clanku.
constexpr std::size_t coins = 13;      // 2d + 1 polynomov nahodnosti.
constexpr std::size_t rows = 7;        // d + 1 zloziek zavazku.
constexpr std::size_t min_choices = 2;      // Minimalny pocet kandidatov.
constexpr std::size_t max_choices = degree; // Maximalny pocet kandidatov (486).
constexpr std::size_t default_choices = 3;  // Predvoleny pocet kandidatov.
constexpr std::size_t trustees = 3;    // Plny prah: potrebne su vsetky podiely.
constexpr std::size_t capacity = 1000; // Maximalny pocet hlasov instancie.

// Kanonicke koeficienty v [0, modulus - 1]; poradie od konstantneho clena.
using Polynomial = std::array<std::uint64_t, degree>;
// Centrovane koeficienty nahodnosti; pri jednom otvarani su v [-1, 1].
using NoisePolynomial = std::array<std::int64_t, degree>;
// Otvaracia nahodnost. Agregat ma absolutnu hodnotu najviac 3 * capacity.
using Randomness = std::array<NoisePolynomial, coins>;
// Verejny zavazok; sprava sa pricitava iba k poslednemu riadku.
using Commitment = std::array<Polynomial, rows>;
// Nahodne casti A1' (6x7) a A2' (1x6); posledny nepouzity polynom je nula.
// Identitna cast matice A je implicitna, nema tajny kluc.
using Key = std::array<std::array<Polynomial, dimension + 1>, rows>;

/**
 * Modularne scitanie bez pretecenia 64-bitoveho medzivysledku.
 * @param a - Kanonicky koeficient prveho operandu.
 * @param b - Kanonicky koeficient druheho operandu.
 * @return Kanonicky sucet modulo Goldilocks.
 */
std::uint64_t add(std::uint64_t a, std::uint64_t b);

/**
 * Modularne nasobenie s prenosnou 64-bitovou aritmetikou.
 * @param a - Kanonicky koeficient prveho operandu.
 * @param b - Kanonicky koeficient druheho operandu.
 * @return Kanonicky sucin modulo Goldilocks.
 */
std::uint64_t multiply_mod(std::uint64_t a, std::uint64_t b);

/**
 * Modularne odcitanie kanonickych koeficientov.
 * @param a - Mensenec v [0, modulus - 1].
 * @param b - Mensitel v [0, modulus - 1].
 * @return Kanonicky rozdiel modulo Goldilocks.
 */
std::uint64_t subtract(std::uint64_t a, std::uint64_t b);

/**
 * Rovnomerne generovanie verejnych parametrov BDLOP cez OpenSSL RAND.
 * @return Matica s nahodnymi koeficientmi; neobsahuje tajne parametre.
 * Vynimky: std::runtime_error pri zlyhani zdroja nahodnosti.
 */
Key generate_key();

/**
 * Generovanie nezavislych ternarnych koeficientov otvaracej nahodnosti.
 * @return Sukromne koeficienty -1, 0 alebo 1 bez modularneho skreslenia.
 * Vynimky: std::runtime_error pri zlyhani zdroja nahodnosti.
 */
Randomness generate_randomness();

/**
 * Plnoprahove zdielanie one-hot hlasu v priestore F_q^486.
 *
 * Proces: Prve dva podiely rovnomerne vzorkuje vo F_q; treti dopocita.
 * Prve tri zlozky rekonstruuju volbu, zvysne rekonstruuju nuly.
 * @param choice - Index vybratej moznosti, 0 az 2.
 * @return Tri sukromne polynomy usporiadane podla cisla autority.
 * Vynimky: Neplatna volba alebo nedostupny zdroj nahodnosti.
 */
std::array<Polynomial, trustees> split_vote(
    std::size_t choice,
    std::size_t choice_count = default_choices);

/**
 * Plnoprahove zdielanie hlasu v lubovolnom koeficiente F_q^486.
 *
 * Prve dva podiely su nezavisle nahodne polynomy. Treti je dopocitany
 * tak, aby sucet troch podielov bol presne zadany vektor modulo q.
 * @param message - Otvoreny vektor, ktory sa nesmie zverejnit.
 * @return Tri sukromne polynomy usporiadane podla cisla autority.
 */
std::array<Polynomial, trustees> split_message(const Polynomial &message);

/**
 * Vypocet Com(x,r) = A*r + (0,x) nad R_q = F_q[X]/Phi_729.
 *
 * Proces: Vypocita polynomove suciny, zredukuje vysoke stupne podla
 * Phi_729 a prida implicitne jednotky matice A aj spravu x.
 * @param key - Verejne, kanonicke parametre generovane pred volbami.
 * @param message - Sukromny podiel alebo agregovana sprava.
 * @param randomness - Sukromne centrovane koeficienty; abs <= 3000.
 * @return Verejny zavazok s koeficientmi v [0, modulus - 1].
 * Vynimky: std::runtime_error pri prekroceni dovolenej nahodnosti.
 */
Commitment
commit(const Key &key, const Polynomial &message, const Randomness &randomness);

/**
 * Aditivna agregacia verejnych zavazkov podla homomorfnej vlastnosti.
 * @param target - Vlastneny agregat; meni sa na sucet s value.
 * @param value - Verejny zavazok z rovnakej sady parametrov.
 */
void accumulate(Commitment &target, const Commitment &value);
} // namespace bdlop

namespace field {
/**
 * Presna radix-2 transformacia s primitivnym korenom odvodenym z 7.
 * @param values - Vstup aj vystup; kanonicke koeficienty Goldilocks.
 * @param inverse - true pre inverziu vratane delenia dlzkou.
 * Vynimky: Dlzka nie je mocninou 2 v rozsahu [2,1024].
 */
void transform(std::vector<std::uint64_t> &values, bool inverse = false);
} // namespace field

#endif
