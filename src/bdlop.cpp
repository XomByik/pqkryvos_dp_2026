/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/bdlop.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Modularna aritmetika, nahodnost a homomorfne zavazky BDLOP.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - OpenSSL: https://docs.openssl.org/3.3/
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/

#include "bdlop.h"

#include <algorithm>
#include <openssl/rand.h>
#include <stdexcept>

namespace bdlop {
namespace {
#if defined(__SIZEOF_INT128__) && !defined(PQVOTE_FORCE_PORTABLE_ARITHMETIC)
__extension__ using Wide = unsigned __int128;
__extension__ using SignedWide = __int128;
#endif

/**
 * Rovnomerne vzorkovanie koeficientu s odmietnutim hodnot >= q.
 * @return Kanonicky prvok Goldilocks; chyba RAND vedie k vynimke.
 */
std::uint64_t random_coefficient() {
    std::uint64_t value;
    do {
        if (RAND_bytes(reinterpret_cast<unsigned char *>(&value),
                       sizeof(value)) != 1)
            throw std::runtime_error("BDLOP coefficient generation failed");
    } while (value >= modulus);
    return value;
}

/**
 * Previes centrovany integralny koeficient na kanonicky prvok pola.
 * @param value - Podpisana hodnota v rozsahu povolenej otvaracej nahodnosti.
 * @return Hodnota v [0, q - 1].
 */
std::uint64_t reduce(std::int64_t value) {
    if (value >= 0)
        return static_cast<std::uint64_t>(value);
    return modulus - static_cast<std::uint64_t>(-value);
}

#if defined(__SIZEOF_INT128__) && !defined(PQVOTE_FORCE_PORTABLE_ARITHMETIC)
/** Prevod sirokeho podpisaneho medzivysledku modulo q. */
std::uint64_t reduce(SignedWide value) {
    value %= static_cast<SignedWide>(modulus);
    if (value < 0)
        value += modulus;
    return static_cast<std::uint64_t>(value);
}
#endif

/**
 * Sucin verejneho polynomu a centrovanej nahodnosti modulo Phi_729.
 *
 * Proces: Najprv vypocita obycajnu konvoluciu. Potom od najvyssieho
 * stupna pouzije X^486 = -X^243 - 1. Opakovane znizenie stupna je
 * potrebne aj pre cleny X^729 az X^970; nega-cyklicka redukcia nestaci.
 * @param a - Kanonicke verejne koeficienty.
 * @param b - Sukromne centrovane koeficienty s abs <= 3000.
 * @return Kanonicky sucin v R_q.
 */
Polynomial multiply(const Polynomial &a, const NoisePolynomial &b) {
#if defined(__SIZEOF_INT128__) && !defined(PQVOTE_FORCE_PORTABLE_ARITHMETIC)
    std::array<SignedWide, 2 * degree - 1> product{};
    for (std::size_t i = 0; i < degree; ++i)
        for (std::size_t j = 0; j < degree; ++j)
            product[i + j] += static_cast<SignedWide>(a[i]) * b[j];
    for (std::size_t i = product.size(); i-- > degree;) {
        product[i - degree] -= product[i];
        product[i - degree / 2] -= product[i];
    }
    Polynomial out{};
    for (std::size_t i = 0; i < degree; ++i)
        out[i] = reduce(product[i]);
    return out;
#else
    std::array<std::uint64_t, 2 * degree - 1> product{};
    for (std::size_t i = 0; i < degree; ++i)
        for (std::size_t j = 0; j < degree; ++j) {
            const auto coefficient = b[j];
            const auto magnitude = static_cast<std::uint64_t>(
                coefficient < 0 ? -coefficient : coefficient);
            const auto term = multiply_mod(a[i], magnitude);
            auto &sum = product[i + j];
            sum = coefficient < 0 ? subtract(sum, term) : add(sum, term);
        }
    for (std::size_t i = product.size(); i-- > degree;) {
        const auto coefficient = product[i];
        product[i - degree] = subtract(product[i - degree], coefficient);
        product[i - degree / 2] =
            subtract(product[i - degree / 2], coefficient);
    }
    Polynomial out{};
    for (std::size_t i = 0; i < degree; ++i)
        out[i] = product[i];
    return out;
#endif
}
} // namespace

std::uint64_t add(std::uint64_t a, std::uint64_t b) {
    return a >= modulus - b ? a - (modulus - b) : a + b;
}

std::uint64_t multiply_mod(std::uint64_t a, std::uint64_t b) {
#if defined(__SIZEOF_INT128__) && !defined(PQVOTE_FORCE_PORTABLE_ARITHMETIC)
    return static_cast<std::uint64_t>(Wide(a) * b % modulus);
#else
    const auto a_low = static_cast<std::uint64_t>(
        static_cast<std::uint32_t>(a));
    const auto a_high = a >> 32;
    const auto b_low = static_cast<std::uint64_t>(
        static_cast<std::uint32_t>(b));
    const auto b_high = b >> 32;

    const auto low_low = a_low * b_low;
    auto high = a_high * b_high;
    auto low = low_low;

    const auto low_high = a_low * b_high;
    auto previous = low;
    low += low_high << 32;
    high += (low_high >> 32) + (low < previous ? 1 : 0);

    const auto high_low = a_high * b_low;
    previous = low;
    low += high_low << 32;
    high += (high_low >> 32) + (low < previous ? 1 : 0);

    // The low limb may be larger than q; normalize it before modular add.
    if (low >= modulus)
        low -= modulus;

    // For B = 2^32, B^2 = B - 1 modulo B^2 - B + 1.
    // Therefore 2^64 = B^2 = B - 1, which folds the high limb.
    const auto folded_low = high & 0xffffffffULL;
    const auto folded_high = high >> 32;
    auto result = add(low, folded_low << 32);
    result = subtract(result, folded_low);
    return subtract(result, folded_high);
#endif
}

std::uint64_t subtract(std::uint64_t a, std::uint64_t b) {
    return a >= b ? a - b : modulus - (b - a);
}

Key generate_key() {
    Key out{};
    for (std::size_t row = 0; row < rows; ++row)
        for (std::size_t column = 0;
             column < dimension + (row < dimension ? 1 : 0);
             ++column)
            for (auto &coefficient : out[row][column])
                coefficient = random_coefficient();
    return out;
}

Randomness generate_randomness() {
    Randomness out{};
    for (auto &polynomial : out)
        for (auto &coefficient : polynomial) {
            unsigned char value;
            do {
                if (RAND_bytes(&value, 1) != 1)
                    throw std::runtime_error("BDLOP randomness failed");
            } while (value == 255);
            coefficient = static_cast<int>(value % 3) - 1;
        }
    return out;
}

std::array<Polynomial, trustees> split_vote(std::size_t choice) {
    if (choice >= choices)
        throw std::runtime_error("choice must be 0, 1, or 2");
    Polynomial message{};
    message[choice] = 1;
    return split_message(message);
}

std::array<Polynomial, trustees> split_message(const Polynomial &message) {
    std::array<Polynomial, trustees> shares{};
    for (std::size_t i = 0; i < degree; ++i) {
        shares[0][i] = random_coefficient();
        shares[1][i] = random_coefficient();
        shares[2][i] = subtract(
            message[i], add(shares[0][i], shares[1][i]));
    }
    return shares;
}

Commitment commit(const Key &key,
                  const Polynomial &message,
                  const Randomness &randomness) {
    for (const auto &polynomial : randomness)
        for (const auto coefficient : polynomial)
            if (coefficient < -static_cast<std::int64_t>(trustees * capacity) ||
                coefficient > static_cast<std::int64_t>(trustees * capacity))
                throw std::runtime_error("BDLOP randomness exceeds capacity");
    Commitment out{};
    for (std::size_t row = 0; row < rows; ++row) {
        // A1 = (A1', I_d); A2 = (A2', 1, 0, ..., 0).
        const auto identity = row < dimension ? dimension + 1 + row : dimension;
        for (std::size_t i = 0; i < degree; ++i)
            out[row][i] = reduce(randomness[identity][i]);
        const auto columns = dimension + (row < dimension ? 1 : 0);
        for (std::size_t column = 0; column < columns; ++column) {
            const auto product = multiply(key[row][column], randomness[column]);
            for (std::size_t i = 0; i < degree; ++i)
                out[row][i] = add(out[row][i], product[i]);
        }
    }
    for (std::size_t i = 0; i < degree; ++i)
        out[dimension][i] = add(out[dimension][i], message[i]);
    return out;
}

void accumulate(Commitment &target, const Commitment &value) {
    for (std::size_t row = 0; row < rows; ++row)
        for (std::size_t i = 0; i < degree; ++i)
            target[row][i] = add(target[row][i], value[row][i]);
}
} // namespace bdlop

namespace field {
namespace {
/** Modularny sucin vypocitany prenosnou 64-bitovou aritmetikou. */
std::uint64_t multiply(std::uint64_t a, std::uint64_t b) {
    return bdlop::multiply_mod(a, b);
}

/** Modularne mocnenie, pouzite na korene a inverzie konstant. */
std::uint64_t power(std::uint64_t a, std::uint64_t exponent) {
    std::uint64_t out = 1;
    while (exponent) {
        if (exponent & 1)
            out = multiply(out, a);
        a = multiply(a, a);
        exponent >>= 1;
    }
    return out;
}
} // namespace

void transform(std::vector<std::uint64_t> &values, bool inverse) {
    const auto n = values.size();
    if (n < 2 || n > 1024 || (n & (n - 1)))
        throw std::runtime_error("unsupported field transform length");
    const auto root = power(7, (bdlop::modulus - 1) / n);
    if (power(root, n) != 1 || power(root, n / 2) == 1)
        throw std::runtime_error("field transform root has wrong order");
    for (std::size_t i = 1, j = 0; i < n; ++i) {
        auto bit = n >> 1;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j)
            std::swap(values[i], values[j]);
    }
    const auto base = inverse ? power(root, bdlop::modulus - 2) : root;
    for (std::size_t width = 2; width <= n; width *= 2) {
        const auto step = power(base, n / width);
        for (std::size_t start = 0; start < n; start += width) {
            std::uint64_t twiddle = 1;
            for (std::size_t j = 0; j < width / 2; ++j) {
                const auto a = values[start + j];
                const auto b = multiply(values[start + j + width / 2], twiddle);
                values[start + j] = bdlop::add(a, b);
                values[start + j + width / 2] = bdlop::subtract(a, b);
                twiddle = multiply(twiddle, step);
            }
        }
    }
    if (inverse) {
        const auto scale = power(n, bdlop::modulus - 2);
        for (auto &value : values)
            value = multiply(value, scale);
    }
}
} // namespace field
