/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/bdlop.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Modularna aritmetika, nahodnost a homomorfne zavazky BDLOP.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - OpenSSL: https://docs.openssl.org/3.3/
 **********************************************************************/

#include "bdlop.h"

#include <algorithm>
#include <array>
#include <memory>
#include <mutex>
#include <openssl/rand.h>
#include <stdexcept>
#include <vector>

namespace bdlop {
namespace {
constexpr std::size_t ntt_size = 1024;

void ensure_ntt_tables(std::array<std::uint64_t, ntt_size> &fwd_roots,
                       std::array<std::uint64_t, ntt_size> &inv_roots,
                       std::uint64_t &inv_scale) {
    static std::once_flag once;
    static std::array<std::uint64_t, ntt_size> s_fwd{};
    static std::array<std::uint64_t, ntt_size> s_inv{};
    static std::uint64_t s_scale = 0;
    std::call_once(once, []() {
        auto pow_mod = [](std::uint64_t a, std::uint64_t e) {
            std::uint64_t out = 1;
            while (e) {
                if (e & 1)
                    out = multiply_mod(out, a);
                a = multiply_mod(a, a);
                e >>= 1;
            }
            return out;
        };
        const auto root = pow_mod(7, (modulus - 1) / ntt_size);
        const auto inv_root = pow_mod(root, modulus - 2);
        s_scale = pow_mod(ntt_size, modulus - 2);
        for (std::size_t width = 2; width <= ntt_size; width *= 2) {
            const auto half = width / 2;
            const auto fstep = pow_mod(root, ntt_size / width);
            const auto istep = pow_mod(inv_root, ntt_size / width);
            std::uint64_t fw = 1, iw = 1;
            for (std::size_t j = 0; j < half; ++j) {
                s_fwd[half + j] = fw;
                s_inv[half + j] = iw;
                fw = multiply_mod(fw, fstep);
                iw = multiply_mod(iw, istep);
            }
        }
    });
    fwd_roots = s_fwd;
    inv_roots = s_inv;
    inv_scale = s_scale;
}

void ntt_1024(std::array<std::uint64_t, ntt_size> &values, bool inverse) {
    static std::array<std::uint64_t, ntt_size> fwd_roots{};
    static std::array<std::uint64_t, ntt_size> inv_roots{};
    static std::uint64_t inv_scale = 0;
    static std::once_flag init_flag;
    std::call_once(init_flag, [&]() {
        ensure_ntt_tables(fwd_roots, inv_roots, inv_scale);
    });
    const auto &roots = inverse ? inv_roots : fwd_roots;
    for (std::size_t i = 1, j = 0; i < ntt_size; ++i) {
        auto bit = ntt_size >> 1;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j)
            std::swap(values[i], values[j]);
    }
    for (std::size_t width = 2; width <= ntt_size; width *= 2) {
        const auto half = width / 2;
        for (std::size_t start = 0; start < ntt_size; start += width) {
            for (std::size_t j = 0; j < half; ++j) {
                const auto a = values[start + j];
                const auto b =
                    multiply_mod(values[start + j + half], roots[half + j]);
                values[start + j] = add(a, b);
                values[start + j + half] = subtract(a, b);
            }
        }
    }
    if (inverse) {
        for (auto &value : values)
            value = multiply_mod(value, inv_scale);
    }
}

using NttKey =
    std::array<std::array<std::array<std::uint64_t, ntt_size>, dimension + 1>,
               rows>;

std::shared_ptr<const NttKey> cached_ntt_key(const Key &key) {
    struct CachedEntry {
        Key key;
        std::shared_ptr<const NttKey> ntt;
    };
    static std::mutex key_mutex;
    static std::vector<CachedEntry> cache;
    std::lock_guard<std::mutex> lock(key_mutex);
    for (const auto &entry : cache) {
        if (entry.key[0][0][0] == key[0][0][0] &&
            entry.key[rows - 1][dimension - 1][degree - 1] ==
                key[rows - 1][dimension - 1][degree - 1] &&
            entry.key == key)
            return entry.ntt;
    }
    auto ntt = std::make_shared<NttKey>();
    for (std::size_t row = 0; row < rows; ++row) {
        const auto columns = dimension + (row < dimension ? 1 : 0);
        for (std::size_t col = 0; col < columns; ++col) {
            (*ntt)[row][col].fill(0);
            std::copy_n(key[row][col].begin(), degree,
                        (*ntt)[row][col].begin());
            ntt_1024((*ntt)[row][col], false);
        }
    }
    if (cache.size() >= 8)
        cache.erase(cache.begin());
    cache.push_back(CachedEntry{key, ntt});
    return ntt;
}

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
__extension__ using Wide = unsigned __int128;
#endif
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

std::array<Polynomial, trustees> split_vote(std::size_t choice,
                                            std::size_t choice_count) {
    if (choice_count < min_choices || choice_count > max_choices)
        throw std::runtime_error("candidate count must be 2..486");
    if (choice >= choice_count)
        throw std::runtime_error("choice index out of range");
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
    const auto ntt_key_ptr = cached_ntt_key(key);
    const auto &ntt_key = *ntt_key_ptr;
    std::array<std::array<std::uint64_t, ntt_size>, dimension + 1> r_ntt{};
    for (std::size_t col = 0; col <= dimension; ++col) {
        r_ntt[col].fill(0);
        for (std::size_t i = 0; i < degree; ++i)
            r_ntt[col][i] = reduce(randomness[col][i]);
        ntt_1024(r_ntt[col], false);
    }
    Commitment out{};
    std::array<std::uint64_t, ntt_size> acc{};
    for (std::size_t row = 0; row < rows; ++row) {
        acc.fill(0);
        const auto columns = dimension + (row < dimension ? 1 : 0);
        for (std::size_t column = 0; column < columns; ++column) {
            const auto &a_vec = ntt_key[row][column];
            const auto &r_vec = r_ntt[column];
            for (std::size_t i = 0; i < ntt_size; ++i)
                acc[i] = add(acc[i], multiply_mod(a_vec[i], r_vec[i]));
        }
        ntt_1024(acc, true);
        for (std::size_t i = 2 * degree - 1; i-- > degree;) {
            const auto coeff = acc[i];
            acc[i - degree] = subtract(acc[i - degree], coeff);
            acc[i - degree / 2] = subtract(acc[i - degree / 2], coeff);
        }
        // A1 = (A1', I_d); A2 = (A2', 1, 0, ..., 0).
        const auto identity = row < dimension ? dimension + 1 + row : dimension;
        for (std::size_t i = 0; i < degree; ++i)
            out[row][i] = add(acc[i], reduce(randomness[identity][i]));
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
