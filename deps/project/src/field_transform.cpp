/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/src/field_transform.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Modularne motyliky FFT bez zaokruhlovania.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#include "field_transform.h"
#include "bdlop.h"
#include <algorithm>
#include <stdexcept>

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
