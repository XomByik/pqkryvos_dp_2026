/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/tests/fast_goldilocks_tests.cpp
 * Verzia: 0.1.0
 * Datum: 16.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Porovnava nativnu aritmetiku s priamym vypoctom v poli.
 * Vyuzite zdroje:
 * - PQKryvos: https://github.com/HicolasNuber/pqkryvos
 * Podrobnosti: deps/project/docs/PERFORMANCE.md
 ************************************************************************/

#include "fast_goldilocks.hpp"

#include <cstdint>
#include <iostream>
#include <random>
#include <stdexcept>

namespace {
using Field = libff::goldilocks_Fp;
constexpr std::uint64_t prime = Field::modulus_u64;

std::uint64_t canonical(const Field &value) {
    return static_cast<std::uint64_t>(value.as_bigint().data[0]);
}

void require(bool condition, const char *message) {
    if (!condition)
        throw std::runtime_error(message);
}

void boundary_tests() {
    const Field max(prime - 1);
    require(canonical(Field(2) + Field(3)) == 5, "addition failed");
    require(canonical(Field(2) * Field(3)) == 6, "multiplication failed");
    require(canonical(max + Field(1)) == 0, "addition wrap failed");
    require(canonical(max * max) == 1, "multiplication wrap failed");
    require(canonical(max - Field(1)) == prime - 2,
            "subtraction failed");
    require(canonical(-Field(1)) == prime - 1, "negation failed");
    require(canonical(Field(7).inverse() * Field(7)) == 1,
            "inverse failed");
    require(Field(2).mont_repr.data[0] == 18446744060824649729ULL,
            "Montgomery encoding changed");
}

void randomized_tests() {
    std::mt19937_64 generator(0x50514b5259564f53ULL);
    for (std::size_t index = 0; index < 100000; ++index) {
        const auto left = generator() % prime;
        const auto right = generator() % prime;
        const Field a(left), b(right);

        const auto expected_sum = static_cast<std::uint64_t>(
            (static_cast<__uint128_t>(left) + right) % prime);
        const auto expected_product = static_cast<std::uint64_t>(
            (static_cast<__uint128_t>(left) * right) % prime);
        const auto expected_difference = static_cast<std::uint64_t>(
            (static_cast<__uint128_t>(left) + prime - right) % prime);

        require(canonical(a + b) == expected_sum, "random addition failed");
        require(canonical(a * b) == expected_product,
                "random multiplication failed");
        require(canonical(a - b) == expected_difference,
                "random subtraction failed");
    }
}

void random_element_tests() {
    for (std::size_t index = 0; index < 100; ++index)
        require(canonical(Field::random_element()) < prime,
                "random field element is out of range");
}
} // namespace

int main() {
    try {
        libff::init_goldilocks_field();
        boundary_tests();
        randomized_tests();
        random_element_tests();
        std::cout << "Goldilocks arithmetic passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "Goldilocks arithmetic failed: " << error.what()
                  << '\n';
        return 1;
    }
}
