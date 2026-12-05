/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/src/mlkem_relation.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Nezavisla skalarna reprezentacia vztahu K-PKE.Decrypt.
 * Vyuzite zdroje:
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#include "mlkem_relation.h"

#include <openssl/evp.h>
#include <stdexcept>

namespace mlkem {
namespace {
/** Kanonicky zostatok aj pre zaporne cele koeficienty. */
int reduce(int value) {
    const int remainder = value % modulus;
    return remainder < 0 ? remainder + modulus : remainder;
}

/** Modularne mocnenie na vypocet korenov pri inverznej NTT. */
int power(int base, int exponent) {
    int result = 1;
    while (exponent) {
        if (exponent & 1)
            result = reduce(result * base);
        base = reduce(base * base);
        exponent >>= 1;
    }
    return result;
}

/** Obratenie siedmich bitov indexu, ako v BitRev7 z FIPS 203. */
int reverse(int value) {
    int result = 0;
    for (int i = 0; i < 7; ++i) {
        result = 2 * result + (value & 1);
        value >>= 1;
    }
    return result;
}

/**
 * Inverzia dvoch DFT dlzky 128 bez Montgomery reprezentacie.
 *
 * Proces: Parne a neparne koeficienty su vyhodnotene v korenoch
 * 17^(2*BitRev7(i)+1). Inverzna suma sa deli 128 a odstrani faktor
 * 17^j. Tym sa vyhneme zavislosti na internom NTT kode liboqs.
 */
Polynomial inverse_ntt(const Polynomial &encoded) {
    Polynomial out{};
    const int inverse_length = power(128, modulus - 2);
    for (int j = 0; j < 128; ++j) {
        int even = 0, odd = 0;
        for (int i = 0; i < 128; ++i) {
            const int exponent =
                (3328 - ((2 * reverse(i) + 1) * j) % 3328) % 3328;
            const int factor = power(17, exponent);
            even = reduce(even + encoded[2 * i] * factor);
            odd = reduce(odd + encoded[2 * i + 1] * factor);
        }
        out[2 * j] = reduce(even * inverse_length);
        out[2 * j + 1] = reduce(odd * inverse_length);
    }
    return out;
}

/**
 * ByteDecode_d bez stratovej konverzie; bajty maju poradie little endian.
 * @param bytes - Jeden kodovany polynom.
 * @param width - Pocet bitov, 12 pre kluc, 10 alebo 4 pre ciphertext.
 */
Polynomial decode(std::string_view bytes, unsigned width) {
    if (bytes.size() != degree * width / 8)
        throw std::runtime_error("invalid ML-KEM polynomial length");
    Polynomial out{};
    for (std::size_t i = 0; i < degree; ++i)
        for (unsigned bit = 0; bit < width; ++bit) {
            const auto position = i * width + bit;
            out[i] |= ((static_cast<unsigned char>(bytes[position / 8]) >>
                        (position % 8)) &
                       1)
                      << bit;
        }
    if (width == 12)
        for (const int coefficient : out)
            if (coefficient >= modulus)
                throw std::runtime_error("noncanonical ML-KEM key");
    return out;
}

/**
 * SampleNTT z SHAKE128(rho || column || row).
 * Odmietnute 12-bitove koeficienty sa nepouziju ani neredukuju.
 */
Polynomial
sample(std::string_view rho, unsigned char row, unsigned char column) {
    std::string seed(rho);
    seed.push_back(static_cast<char>(column));
    seed.push_back(static_cast<char>(row));
    // 4096 bajtov je viac nez dostatocny prefix; nedostatok je chyba.
    std::array<unsigned char, 4096> bytes{};
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context)
        throw std::runtime_error("SHAKE128 allocation failed");
    const bool ok =
        EVP_DigestInit_ex(context, EVP_shake128(), nullptr) == 1 &&
        EVP_DigestUpdate(context, seed.data(), seed.size()) == 1 &&
        EVP_DigestFinalXOF(context, bytes.data(), bytes.size()) == 1;
    EVP_MD_CTX_free(context);
    if (!ok)
        throw std::runtime_error("SHAKE128 failed");
    Polynomial out{};
    std::size_t used = 0;
    for (std::size_t offset = 0; offset + 2 < bytes.size(); offset += 3) {
        const int first = (bytes[offset] | (bytes[offset + 1] << 8)) & 4095;
        const int second = (bytes[offset + 1] >> 4) | (bytes[offset + 2] << 4);
        for (const int candidate : {first, second}) {
            if (candidate < modulus)
                out[used++] = candidate;
            if (used == degree)
                return inverse_ntt(out);
        }
    }
    throw std::runtime_error("ML-KEM rejection sampling prefix exhausted");
}

/**
 * Cely skalarny sucin v Z[X]/(X^256+1), bez modularnej redukcie.
 * Maximalne velkosti su pod 6 milionov, int nepretecie.
 */
Polynomial product(const Vector &a, const Vector &b) {
    Polynomial out{};
    for (std::size_t k = 0; k < dimension; ++k)
        for (std::size_t i = 0; i < degree; ++i)
            for (std::size_t j = 0; j < degree; ++j) {
                const auto index = i + j;
                out[index % degree] +=
                    (index < degree ? 1 : -1) * a[k][i] * b[k][j];
            }
    return out;
}
} // namespace

PublicRelation public_relation(std::string_view public_key) {
    if (public_key.size() != 1184)
        throw std::runtime_error("invalid ML-KEM-768 public key length");
    PublicRelation out{};
    for (std::size_t i = 0; i < dimension; ++i) {
        out.value[i] = inverse_ntt(decode(public_key.substr(384 * i, 384), 12));
        for (std::size_t j = 0; j < dimension; ++j)
            out.matrix[i][j] = sample(public_key.substr(1152, 32), i, j);
    }
    return out;
}

SecretRelation secret_relation(const PublicRelation &public_values,
                               std::string_view secret_key) {
    if (secret_key.size() != 2400)
        throw std::runtime_error("invalid ML-KEM-768 secret key length");
    SecretRelation out{};
    for (std::size_t k = 0; k < dimension; ++k) {
        out.secret[k] =
            inverse_ntt(decode(secret_key.substr(384 * k, 384), 12));
        for (int &coefficient : out.secret[k]) {
            if (coefficient > modulus / 2)
                coefficient -= modulus;
            if (coefficient < -2 || coefficient > 2)
                throw std::runtime_error("ML-KEM secret is not short");
        }
    }
    for (std::size_t row = 0; row < dimension; ++row) {
        const auto computed = product(public_values.matrix[row], out.secret);
        for (std::size_t i = 0; i < degree; ++i) {
            int error = reduce(public_values.value[row][i] - computed[i]);
            if (error > modulus / 2)
                error -= modulus;
            if (error < -2 || error > 2)
                throw std::runtime_error("ML-KEM key relation is not short");
            out.error[row][i] = error;
            out.key_quotient[row][i] =
                (computed[i] + error - public_values.value[row][i]) / modulus;
        }
    }
    return out;
}

CipherRelation cipher_relation(std::string_view ciphertext) {
    if (ciphertext.size() != 1088)
        throw std::runtime_error("invalid ML-KEM-768 ciphertext length");
    CipherRelation out{};
    for (std::size_t k = 0; k < dimension; ++k) {
        out.u[k] = decode(ciphertext.substr(320 * k, 320), 10);
        for (int &coefficient : out.u[k])
            coefficient = (coefficient * modulus + 512) >> 10;
    }
    out.v = decode(ciphertext.substr(960, 128), 4);
    for (int &coefficient : out.v)
        coefficient = (coefficient * modulus + 8) >> 4;
    return out;
}

DecryptionRelation decrypt_relation(const SecretRelation &secret,
                                    const CipherRelation &ciphertext) {
    DecryptionRelation out{};
    out.message.resize(32, '\0');
    const auto computed = product(ciphertext.u, secret.secret);
    for (std::size_t i = 0; i < degree; ++i) {
        const int raw = ciphertext.v[i] - computed[i];
        out.residue[i] = reduce(raw);
        out.quotient[i] = (raw - out.residue[i]) / modulus;
        const auto bit = ((2 * out.residue[i] + 1664) / modulus) & 1;
        out.message[i / 8] |= static_cast<char>(bit << (i % 8));
    }
    return out;
}
} // namespace mlkem
