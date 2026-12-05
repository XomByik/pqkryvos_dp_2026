/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/fast_goldilocks.hpp
 * Verzia: 0.1.0
 * Datum: 16.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Rychla 64-bitova aritmetika pola Goldilocks pre Ligero.
 * Zachovava dvojlimbovu Montgomery reprezentaciu libff.
 * Vyuzite zdroje:
 * - PQKryvos: https://github.com/HicolasNuber/pqkryvos
 * - Goldilocks: https://github.com/HicolasNuber/pqkryvos
 * Podrobnosti: deps/project/docs/PERFORMANCE.md
 ************************************************************************/

#ifndef PQVOTE_FAST_GOLDILOCKS_HPP
#define PQVOTE_FAST_GOLDILOCKS_HPP

#include <libff/algebra/field_utils/field_utils.hpp>
#include <cstdint>
#include <iosfwd>
#include <type_traits>
#include <vector>

namespace libff {

constexpr std::size_t goldilocks_limbs = 2;
extern bigint<goldilocks_limbs> goldilocks_modulus;

class goldilocks_Fp {
public:
    bigint<goldilocks_limbs> mont_repr;

    static const bigint<goldilocks_limbs> &mod;
    static constexpr std::size_t num_limbs = goldilocks_limbs;
    static constexpr std::size_t s = 32;
    static constexpr std::size_t modulus_bits = 64;
    static constexpr std::uint64_t modulus_u64 =
        18446744069414584321ULL;

    static bigint<goldilocks_limbs> euler;
    static bigint<goldilocks_limbs> t;
    static bigint<goldilocks_limbs> t_minus_1_over_2;
    static bigint<goldilocks_limbs> Rsquared;
    static bigint<goldilocks_limbs> Rcubed;
    static std::size_t num_bits;
    static mp_limb_t inv;
    static goldilocks_Fp multiplicative_generator;
    static goldilocks_Fp root_of_unity;
    static goldilocks_Fp nqr;
    static goldilocks_Fp nqr_to_t;

    goldilocks_Fp() = default;

    template <typename Integer,
              typename = std::enable_if_t<
                  std::is_integral_v<Integer>>>
    goldilocks_Fp(Integer value) {
        set_integral(value);
    }

    goldilocks_Fp(long value, bool is_unsigned);
    explicit goldilocks_Fp(const char *value);
    goldilocks_Fp(const bigint<goldilocks_limbs> &value);

    goldilocks_Fp &operator+=(const goldilocks_Fp &other);
    goldilocks_Fp &operator-=(const goldilocks_Fp &other);
    goldilocks_Fp &operator*=(const goldilocks_Fp &other);
    goldilocks_Fp &operator^=(unsigned long exponent);
    goldilocks_Fp &operator^=(
        const bigint<goldilocks_limbs> &exponent);

    template <std::size_t N>
    goldilocks_Fp &operator^=(const bigint<N> &exponent) {
        *this = power(exponent);
        return *this;
    }

    goldilocks_Fp operator+(const goldilocks_Fp &other) const;
    goldilocks_Fp operator-(const goldilocks_Fp &other) const;
    goldilocks_Fp operator*(const goldilocks_Fp &other) const;
    goldilocks_Fp operator^(unsigned long exponent) const;
    goldilocks_Fp operator^(
        const bigint<goldilocks_limbs> &exponent) const;

    template <std::size_t N>
    goldilocks_Fp operator^(const bigint<N> &exponent) const {
        return power(exponent);
    }

    goldilocks_Fp operator-() const;
    bool operator==(const goldilocks_Fp &other) const;
    bool operator!=(const goldilocks_Fp &other) const;
    bool is_zero() const;

    goldilocks_Fp squared() const;
    goldilocks_Fp &square();
    goldilocks_Fp inverse() const;
    goldilocks_Fp &invert();
    goldilocks_Fp pow(std::uint64_t exponent) const;

    static goldilocks_Fp zero();
    static goldilocks_Fp one();
    static goldilocks_Fp random_element();
    static constexpr std::size_t extension_degree() { return 1; }
    static constexpr std::size_t ceil_size_in_bits() { return 64; }
    static constexpr std::size_t floor_size_in_bits() { return 63; }

    bigint<goldilocks_limbs> as_bigint() const;
    unsigned long as_ulong() const;
    std::vector<std::uint64_t> to_words() const;
    bool from_words(std::vector<std::uint64_t> words);
    void clear();
    void randomize();

    friend std::ostream &operator<<(std::ostream &output,
                                    const goldilocks_Fp &value);
    friend std::istream &operator>>(std::istream &input,
                                    goldilocks_Fp &value);

private:
    static std::uint64_t reduce128(__uint128_t value);
    void set_canonical(std::uint64_t value);

    template <typename Integer>
    void set_integral(Integer value) {
        if constexpr (std::is_signed_v<Integer>) {
            if (value < 0) {
                const auto magnitude =
                    static_cast<std::uint64_t>(-(value + 1)) + 1;
                const auto remainder = magnitude % modulus_u64;
                set_canonical(remainder ? modulus_u64 - remainder : 0);
                return;
            }
        }
        set_canonical(static_cast<std::uint64_t>(value));
    }

    template <std::size_t N>
    goldilocks_Fp power(const bigint<N> &exponent) const {
        goldilocks_Fp result = one();
        goldilocks_Fp base = *this;
        for (std::size_t limb = 0; limb < N; ++limb) {
            auto bits = exponent.data[limb];
            for (std::size_t bit = 0; bit < GMP_NUMB_BITS; ++bit) {
                if (bits & 1)
                    result *= base;
                base *= base;
                bits >>= 1;
            }
        }
        return result;
    }
};

template <> struct is_additive<goldilocks_Fp> : std::false_type {};
template <> struct is_multiplicative<goldilocks_Fp> : std::true_type {};

void init_goldilocks_field();

} // namespace libff

#endif
