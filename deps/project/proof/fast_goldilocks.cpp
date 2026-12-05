/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/fast_goldilocks.cpp
 * Verzia: 0.1.0
 * Datum: 16.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Nativne operacie pola Goldilocks s Montgomery reprezentaciou.
 * Vyuzite zdroje:
 * - PQKryvos: https://github.com/HicolasNuber/pqkryvos
 * - Goldilocks: https://github.com/HicolasNuber/pqkryvos
 * Podrobnosti: deps/project/docs/PERFORMANCE.md
 ************************************************************************/

#include "fast_goldilocks.hpp"
#include <libff/algebra/fields/goldilocks_pp.hpp>

#include <algorithm>
#include <iostream>
#include <random>
#include <string>

namespace libff {
namespace {
constexpr std::uint64_t radix_mod = 4294967295ULL;
constexpr std::uint64_t radix = 18446744065119617025ULL;
constexpr std::uint64_t radix_inverse = 4294967295ULL;
} // namespace

bigint<goldilocks_limbs> goldilocks_modulus;
const bigint<goldilocks_limbs> &goldilocks_Fp::mod = goldilocks_modulus;
bigint<goldilocks_limbs> goldilocks_Fp::euler;
bigint<goldilocks_limbs> goldilocks_Fp::t;
bigint<goldilocks_limbs> goldilocks_Fp::t_minus_1_over_2;
bigint<goldilocks_limbs> goldilocks_Fp::Rsquared;
bigint<goldilocks_limbs> goldilocks_Fp::Rcubed;
std::size_t goldilocks_Fp::num_bits = 64;
mp_limb_t goldilocks_Fp::inv = 18446744069414584319ULL;
goldilocks_Fp goldilocks_Fp::multiplicative_generator;
goldilocks_Fp goldilocks_Fp::root_of_unity;
goldilocks_Fp goldilocks_Fp::nqr;
goldilocks_Fp goldilocks_Fp::nqr_to_t;

goldilocks_Fp::goldilocks_Fp(long value, bool is_unsigned) {
    if (is_unsigned || value >= 0) {
        set_canonical(static_cast<std::uint64_t>(value));
        return;
    }
    const auto magnitude = static_cast<std::uint64_t>(-(value + 1)) + 1;
    const auto remainder = magnitude % modulus_u64;
    set_canonical(remainder ? modulus_u64 - remainder : 0);
}

goldilocks_Fp::goldilocks_Fp(const char *value) {
    if (!value || !*value)
        throw std::invalid_argument("empty Goldilocks field value");
    set_canonical(std::stoull(value));
}

goldilocks_Fp::goldilocks_Fp(
    const bigint<goldilocks_limbs> &value) {
    const auto wide = (static_cast<__uint128_t>(value.data[1]) << 64) |
                      value.data[0];
    set_canonical(reduce128(wide));
}

std::uint64_t goldilocks_Fp::reduce128(__uint128_t value) {
    auto low = static_cast<std::uint64_t>(value);
    auto high = static_cast<std::uint64_t>(value >> 64);

    // Goldilocks splna 2^64 = 2^32 - 1 (mod p). Zlozime horne slovo
    // dvakrat; druhy sucin sa zmesti do jedneho 64-bitoveho slova.
    const auto first_fold = static_cast<__uint128_t>(low) +
                            static_cast<__uint128_t>(high) * radix_mod;
    low = static_cast<std::uint64_t>(first_fold);
    high = static_cast<std::uint64_t>(first_fold >> 64);
    const auto second_product = high * radix_mod;
    auto reduced = low + second_product;
    if (reduced < low)
        reduced += radix_mod;
    if (reduced >= modulus_u64)
        reduced -= modulus_u64;
    return reduced;
}

void goldilocks_Fp::set_canonical(std::uint64_t value) {
    if (value >= modulus_u64)
        value -= modulus_u64;
    mont_repr.data[0] = reduce128(
        static_cast<__uint128_t>(value) * radix);
    mont_repr.data[1] = 0;
}

goldilocks_Fp &goldilocks_Fp::operator+=(const goldilocks_Fp &other) {
    const auto left = static_cast<std::uint64_t>(mont_repr.data[0]);
    const auto right = static_cast<std::uint64_t>(other.mont_repr.data[0]);
    auto sum = left + right;
    if (sum < left)
        sum += radix_mod;
    else if (sum >= modulus_u64)
        sum -= modulus_u64;
    mont_repr.data[0] = sum;
    mont_repr.data[1] = 0;
    return *this;
}

goldilocks_Fp &goldilocks_Fp::operator-=(const goldilocks_Fp &other) {
    const auto left = static_cast<std::uint64_t>(mont_repr.data[0]);
    const auto right = static_cast<std::uint64_t>(other.mont_repr.data[0]);
    mont_repr.data[0] = left >= right ? left - right
                                      : modulus_u64 - (right - left);
    mont_repr.data[1] = 0;
    return *this;
}

goldilocks_Fp &goldilocks_Fp::operator*=(const goldilocks_Fp &other) {
    const auto product = static_cast<__uint128_t>(mont_repr.data[0]) *
                         other.mont_repr.data[0];
    const auto canonical = reduce128(product);
    mont_repr.data[0] = reduce128(
        static_cast<__uint128_t>(canonical) * radix_inverse);
    mont_repr.data[1] = 0;
    return *this;
}

goldilocks_Fp goldilocks_Fp::operator+(
    const goldilocks_Fp &other) const {
    auto result = *this;
    result += other;
    return result;
}

goldilocks_Fp goldilocks_Fp::operator- (
    const goldilocks_Fp &other) const {
    auto result = *this;
    result -= other;
    return result;
}

goldilocks_Fp goldilocks_Fp::operator*(
    const goldilocks_Fp &other) const {
    auto result = *this;
    result *= other;
    return result;
}

goldilocks_Fp goldilocks_Fp::operator-() const {
    if (is_zero())
        return *this;
    goldilocks_Fp result;
    result.mont_repr.data[0] =
        modulus_u64 - static_cast<std::uint64_t>(mont_repr.data[0]);
    return result;
}

bool goldilocks_Fp::operator==(const goldilocks_Fp &other) const {
    return mont_repr.data[0] == other.mont_repr.data[0];
}

bool goldilocks_Fp::operator!=(const goldilocks_Fp &other) const {
    return !(*this == other);
}

bool goldilocks_Fp::is_zero() const {
    return mont_repr.data[0] == 0;
}

goldilocks_Fp goldilocks_Fp::squared() const {
    return *this * *this;
}

goldilocks_Fp &goldilocks_Fp::square() {
    *this *= *this;
    return *this;
}

goldilocks_Fp goldilocks_Fp::pow(std::uint64_t exponent) const {
    auto base = *this;
    auto result = one();
    while (exponent) {
        if (exponent & 1)
            result *= base;
        base *= base;
        exponent >>= 1;
    }
    return result;
}

goldilocks_Fp goldilocks_Fp::inverse() const {
    return pow(modulus_u64 - 2);
}

goldilocks_Fp &goldilocks_Fp::invert() {
    *this = inverse();
    return *this;
}

goldilocks_Fp &goldilocks_Fp::operator^=(unsigned long exponent) {
    *this = pow(exponent);
    return *this;
}

goldilocks_Fp &goldilocks_Fp::operator^=(
    const bigint<goldilocks_limbs> &exponent) {
    goldilocks_Fp result = one();
    goldilocks_Fp base = *this;
    for (std::size_t limb = 0; limb < goldilocks_limbs; ++limb) {
        auto bits = exponent.data[limb];
        for (std::size_t bit = 0; bit < GMP_NUMB_BITS; ++bit) {
            if (bits & 1)
                result *= base;
            base *= base;
            bits >>= 1;
        }
    }
    *this = result;
    return *this;
}

goldilocks_Fp goldilocks_Fp::operator^(unsigned long exponent) const {
    return pow(exponent);
}

goldilocks_Fp goldilocks_Fp::operator^(
    const bigint<goldilocks_limbs> &exponent) const {
    auto result = *this;
    result ^= exponent;
    return result;
}

goldilocks_Fp goldilocks_Fp::zero() {
    return goldilocks_Fp();
}

goldilocks_Fp goldilocks_Fp::one() {
    goldilocks_Fp result;
    result.mont_repr.data[0] = radix;
    return result;
}

goldilocks_Fp goldilocks_Fp::random_element() {
    std::random_device generator;
    std::uniform_int_distribution<std::uint64_t> distribution;
    std::uint64_t value = 0;
    do {
        value = distribution(generator);
    } while (value >= modulus_u64);
    return goldilocks_Fp(value);
}

bigint<goldilocks_limbs> goldilocks_Fp::as_bigint() const {
    bigint<goldilocks_limbs> result;
    result.data[0] = reduce128(
        static_cast<__uint128_t>(mont_repr.data[0]) * radix_inverse);
    result.data[1] = 0;
    return result;
}

unsigned long goldilocks_Fp::as_ulong() const {
    return static_cast<unsigned long>(as_bigint().data[0]);
}

std::vector<std::uint64_t> goldilocks_Fp::to_words() const {
    const auto canonical = as_bigint();
    return {static_cast<std::uint64_t>(canonical.data[0]),
            static_cast<std::uint64_t>(canonical.data[1])};
}

bool goldilocks_Fp::from_words(std::vector<std::uint64_t> words) {
    if (words.size() != goldilocks_limbs || words[1] != 0 ||
        words[0] >= modulus_u64)
        return false;
    set_canonical(words[0]);
    return true;
}

void goldilocks_Fp::clear() {
    mont_repr.clear();
}

void goldilocks_Fp::randomize() {
    *this = random_element();
}

std::ostream &operator<<(std::ostream &output,
                         const goldilocks_Fp &value) {
    output << value.as_bigint();
    return output;
}

std::istream &operator>>(std::istream &input, goldilocks_Fp &value) {
    std::string text;
    input >> text;
    if (!input)
        return input;
    try {
        value = goldilocks_Fp(text.c_str());
    } catch (...) {
        input.setstate(std::ios::failbit);
    }
    return input;
}

void init_goldilocks_field() {
    goldilocks_modulus = bigint<goldilocks_limbs>(
        "18446744069414584321");
    goldilocks_Fp::Rsquared = bigint<goldilocks_limbs>("4294967295");
    goldilocks_Fp::Rcubed = bigint<goldilocks_limbs>("1");
    goldilocks_Fp::euler = bigint<goldilocks_limbs>(
        "9223372034707292160");
    goldilocks_Fp::t = bigint<goldilocks_limbs>("4294967295");
    goldilocks_Fp::t_minus_1_over_2 =
        bigint<goldilocks_limbs>("2147483647");
    goldilocks_Fp::multiplicative_generator = goldilocks_Fp(7);
    goldilocks_Fp::root_of_unity =
        goldilocks_Fp("1753635133440165772");
    goldilocks_Fp::nqr = goldilocks_Fp(7);
    goldilocks_Fp::nqr_to_t = goldilocks_Fp(
        "1753635133440165772");
}

void goldilocks_pp::init_public_params() {
    init_goldilocks_field();
}

} // namespace libff
