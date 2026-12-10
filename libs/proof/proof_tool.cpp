/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: proof/proof_tool.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Rozhranie prikazoveho riadka pre tvorbu a overenie Ligero
 * transcriptov; prevod medzi JSON a typmi libiop nad polom Goldilocks.
 *
 * Vyuzite zdroje:
 * - PQKryvos: https://github.com/HicolasNuber/pqkryvos
 * - Circom: https://docs.circom.io/
 * - Clanok: https://eprint.iacr.org/2026/1004
 *
 **********************************************************************/

#include "fast_goldilocks.hpp"
#include <libff/algebra/fields/goldilocks_pp.hpp>

#include "r1cs_json_parser.hpp"
#include "witness_json_parser.hpp"
#include "native_assignment.h"
#include "json.hpp"

#include <libiop/snark/ligero_snark.hpp>
#include <libiop/bcs/common_bcs_parameters.hpp>
#include <filesystem>
#include <simdjson.h>

#include <fstream>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <omp.h>
#include <sstream>
#include <stdexcept>
#include <vector>

using Field = libff::goldilocks_Fp;
using Hash = libiop::binary_hash_digest;
using Transcript = libiop::ligero_snark_argument<Field, Hash>;
using Json = nlohmann::json;

namespace {
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara desiatkovy zapis prvku Goldilocks. Format musi zostat
 * rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::string field_text(const Field &value) {
    return std::to_string(
        static_cast<std::uint64_t>(value.as_bigint().data[0]));
}

/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara male hexadecimalne kodovanie binarneho hashu. Format
 * musi zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param bytes - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::string to_hex(const std::string &bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(bytes.size() * 2, '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto b = static_cast<unsigned char>(bytes[i]);
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 15];
    }
    return out;
}

/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara dekodovanie hex hashu s limitom 1 MiB. Format musi
 * zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param text - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::string from_hex(const std::string &text) {
    if (text.size() % 2 != 0 || text.size() > 1024 * 1024)
        throw std::runtime_error("invalid hash encoding");
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::string out(text.size() / 2, '\0');
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = digit(text[2 * i]), lo = digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            throw std::runtime_error("invalid hash encoding");
        out[i] = static_cast<char>((hi << 4) | lo);
    }
    return out;
}

/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara JSON vektor desiatkovych retazcov. Format musi zostat
 * rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param values - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
Json fields(const std::vector<Field> &values) {
    Json out = Json::array();
    for (const auto &value : values)
        out.push_back(field_text(value));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara JSON matica desiatkovych retazcov. Format musi zostat
 * rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param values - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
Json fields2(const std::vector<std::vector<Field>> &values) {
    Json out = Json::array();
    for (const auto &row : values)
        out.push_back(fields(row));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara JSON trojrozmerne pole desiatkovych retazcov. Format
 * musi zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param values - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
Json fields3(const std::vector<std::vector<std::vector<Field>>> &values) {
    Json out = Json::array();
    for (const auto &matrix : values)
        out.push_back(fields2(matrix));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara JSON matica celociselnych indexov. Format musi zostat
 * rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param values - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
Json sizes2(const std::vector<std::vector<std::size_t>> &values) {
    Json out = Json::array();
    for (const auto &row : values)
        out.push_back(row);
    return out;
}

/**
 * Kontrola velkosti transcriptoveho pola.
 *
 * Popis: Povoluje JSON pole s najviac milionom prvkov; nejde o limit
 * celkovej pamati vnorenych struktur.
 *
 * Parametre:
 * @param value - Pole JSON.
 * @param name - Nazov pola.
 */
void bounded_array(const Json &value, const char *name) {
    if (!value.is_array() || value.size() > 1000000)
        throw std::runtime_error(std::string("invalid proof field: ") + name);
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara prvok Goldilocks z ciselneho retazca. Format musi
 * zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
Field read_field(const Json &value) {
    if (!value.is_string())
        throw std::runtime_error(
            "proof field element must be a decimal string");
    const auto text = value.get<std::string>();
    if (text.empty() || text.size() > 32 ||
        !std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return c >= '0' && c <= '9';
        }))
        throw std::runtime_error("invalid proof field element");
    return parse_field_element<Field>(text);
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara vektor prvkov s kontrolou typu. Format musi zostat
 * rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::vector<Field> read_fields(const Json &value) {
    bounded_array(value, "field vector");
    std::vector<Field> out;
    out.reserve(value.size());
    for (const auto &item : value)
        out.push_back(read_field(item));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara matica prvkov pola. Format musi zostat rovnaky pri
 * tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::vector<std::vector<Field>> read_fields2(const Json &value) {
    bounded_array(value, "field matrix");
    std::vector<std::vector<Field>> out;
    for (const auto &row : value)
        out.push_back(read_fields(row));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara trojrozmerne pole prvkov pre odpovede na dotazy. Format
 * musi zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::vector<std::vector<std::vector<Field>>> read_fields3(const Json &value) {
    bounded_array(value, "field tensor");
    std::vector<std::vector<std::vector<Field>>> out;
    for (const auto &matrix : value)
        out.push_back(read_fields2(matrix));
    return out;
}
/**
 * Prevod dat dokazoveho transcriptu.
 *
 * Popis: Vytvara matica nezapornych indexov najviac 100000000. Format
 * musi zostat rovnaky pri tvorbe aj overovani transcriptu.
 *
 * Parametre:
 * @param value - Vstupne udaje prevodu.
 *
 * Navratova hodnota:
 * @return Prevedene hodnoty; neplatny vstup vedie k vynimke pri
 * nacitani.
 */
std::vector<std::vector<std::size_t>> read_sizes2(const Json &value) {
    bounded_array(value, "index matrix");
    std::vector<std::vector<std::size_t>> out;
    for (const auto &row : value) {
        bounded_array(row, "index vector");
        std::vector<std::size_t> parsed;
        for (const auto &item : row) {
            if (!item.is_number_unsigned() && !item.is_number_integer())
                throw std::runtime_error("invalid transcript index");
            const auto index = item.get<std::int64_t>();
            if (index < 0 || index > 100000000)
                throw std::runtime_error("transcript index out of range");
            parsed.push_back(static_cast<std::size_t>(index));
        }
        out.push_back(std::move(parsed));
    }
    return out;
}

/**
 * Serializacia binarneho Ligero transcriptu.
 *
 * Popis: Koduje hash hodnoty ako hex a prvky pola ako desiatkove
 * retazce. Zachovava Merkleho cesty, dotazy, odpovede a proof-of-work.
 *
 * Parametre:
 * @param proof - Transcript vytvoreny libiop.
 *
 * Navratova hodnota:
 * @return JSON objekt verzie v1.
 */
std::string base64_encode(const std::vector<std::uint8_t> &data) {
    static constexpr char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::uint32_t b0 = data[i];
        const std::uint32_t b1 = i + 1 < data.size() ? data[i + 1] : 0;
        const std::uint32_t b2 = i + 2 < data.size() ? data[i + 2] : 0;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(tbl[(triple >> 18) & 0x3F]);
        out.push_back(tbl[(triple >> 12) & 0x3F]);
        out.push_back(i + 1 < data.size() ? tbl[(triple >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < data.size() ? tbl[triple & 0x3F] : '=');
    }
    return out;
}

std::vector<std::uint8_t> base64_decode(std::string_view input) {
    if (input.size() % 4 != 0)
        throw std::runtime_error("invalid base64 proof blob length");
    static constexpr int8_t inv[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
    std::vector<std::uint8_t> out;
    out.reserve((input.size() / 4) * 3);
    for (std::size_t i = 0; i < input.size(); i += 4) {
        const auto c0 = inv[static_cast<unsigned char>(input[i])];
        const auto c1 = inv[static_cast<unsigned char>(input[i + 1])];
        const bool p2 = input[i + 2] == '=';
        const bool p3 = input[i + 3] == '=';
        const auto c2 = p2 ? 0 : inv[static_cast<unsigned char>(input[i + 2])];
        const auto c3 = p3 ? 0 : inv[static_cast<unsigned char>(input[i + 3])];
        if (c0 < 0 || c1 < 0 || (!p2 && c2 < 0) || (!p3 && c3 < 0) ||
            (p2 && !p3))
            throw std::runtime_error("invalid base64 proof blob");
        const std::uint32_t v =
            (static_cast<std::uint32_t>(c0) << 18) |
            (static_cast<std::uint32_t>(c1) << 12) |
            (static_cast<std::uint32_t>(c2) << 6) |
            static_cast<std::uint32_t>(c3);
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        if (!p2)
            out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        if (!p3)
            out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }
    return out;
}

Json write_transcript(const Transcript &proof) {
    std::vector<std::uint8_t> buf;
    buf.reserve(65536);
    auto put_u32 = [&](std::uint32_t v) {
        for (int s = 0; s < 4; ++s)
            buf.push_back(static_cast<std::uint8_t>((v >> (8 * s)) & 0xFF));
    };
    auto put_u64 = [&](std::uint64_t v) {
        for (int s = 0; s < 8; ++s)
            buf.push_back(static_cast<std::uint8_t>((v >> (8 * s)) & 0xFF));
    };
    auto put_str = [&](const std::string &s) {
        put_u32(static_cast<std::uint32_t>(s.size()));
        buf.insert(buf.end(), s.begin(), s.end());
    };
    auto put_field = [&](const Field &f) {
        put_u64(static_cast<std::uint64_t>(f.as_bigint().data[0]));
    };

    put_str(proof.proof_of_work_);
    put_u64(static_cast<std::uint64_t>(proof.total_depth_without_pruning));

    put_u32(static_cast<std::uint32_t>(proof.prover_messages_.size()));
    for (const auto &row : proof.prover_messages_) {
        put_u32(static_cast<std::uint32_t>(row.size()));
        for (const auto &f : row)
            put_field(f);
    }

    put_u32(static_cast<std::uint32_t>(proof.MT_roots_.size()));
    for (const auto &r : proof.MT_roots_)
        put_str(r);

    put_u32(static_cast<std::uint32_t>(proof.query_positions_.size()));
    for (const auto &row : proof.query_positions_) {
        put_u32(static_cast<std::uint32_t>(row.size()));
        for (const auto idx : row)
            put_u64(static_cast<std::uint64_t>(idx));
    }

    put_u32(static_cast<std::uint32_t>(proof.query_responses_.size()));
    for (const auto &mat : proof.query_responses_) {
        put_u32(static_cast<std::uint32_t>(mat.size()));
        for (const auto &row : mat) {
            put_u32(static_cast<std::uint32_t>(row.size()));
            for (const auto &f : row)
                put_field(f);
        }
    }

    put_u32(static_cast<std::uint32_t>(proof.MT_leaf_positions_.size()));
    for (const auto &row : proof.MT_leaf_positions_) {
        put_u32(static_cast<std::uint32_t>(row.size()));
        for (const auto idx : row)
            put_u64(static_cast<std::uint64_t>(idx));
    }

    put_u32(static_cast<std::uint32_t>(proof.MT_set_membership_proofs_.size()));
    for (const auto &item : proof.MT_set_membership_proofs_) {
        put_u32(static_cast<std::uint32_t>(item.auxiliary_hashes.size()));
        for (const auto &h : item.auxiliary_hashes)
            put_str(h);
        put_u32(static_cast<std::uint32_t>(item.randomness_hashes.size()));
        for (const auto &s : item.randomness_hashes)
            put_str(s);
    }

    return {{"format", "pqkryvos-ligero-transcript-v2"},
            {"blob", base64_encode(buf)}};
}

Transcript read_transcript_bytes(const std::uint8_t *data, std::size_t size) {
    std::size_t off = 0;
    auto need = [&](std::size_t n) {
        if (off + n > size)
            throw std::runtime_error("truncated Ligero binary proof");
    };
    auto get_u32 = [&]() -> std::uint32_t {
        need(4);
        std::uint32_t v = 0;
        for (int s = 0; s < 4; ++s)
            v |= static_cast<std::uint32_t>(data[off++]) << (8 * s);
        return v;
    };
    auto get_u64 = [&]() -> std::uint64_t {
        need(8);
        std::uint64_t v = 0;
        for (int s = 0; s < 8; ++s)
            v |= static_cast<std::uint64_t>(data[off++]) << (8 * s);
        return v;
    };
    auto get_str = [&]() -> std::string {
        const auto len = get_u32();
        if (len > 1024 * 1024)
            throw std::runtime_error("oversized hash in proof");
        need(len);
        std::string s(reinterpret_cast<const char *>(data + off), len);
        off += len;
        return s;
    };
    auto get_field = [&]() -> Field {
        const auto v = get_u64();
        if (v >= Field::modulus_u64)
            throw std::runtime_error("invalid Goldilocks field element");
        return Field(v);
    };
    auto check_count = [](std::uint32_t c) {
        if (c > 1000000)
            throw std::runtime_error("oversized array in proof");
        return c;
    };

    Transcript proof;
    proof.proof_of_work_ = get_str();
    proof.total_depth_without_pruning = static_cast<std::size_t>(get_u64());

    const auto pm_rows = check_count(get_u32());
    proof.prover_messages_.resize(pm_rows);
    for (auto &row : proof.prover_messages_) {
        const auto cols = check_count(get_u32());
        row.reserve(cols);
        for (std::uint32_t c = 0; c < cols; ++c)
            row.push_back(get_field());
    }

    const auto roots_n = check_count(get_u32());
    proof.MT_roots_.reserve(roots_n);
    for (std::uint32_t i = 0; i < roots_n; ++i)
        proof.MT_roots_.push_back(get_str());

    const auto qp_rows = check_count(get_u32());
    proof.query_positions_.resize(qp_rows);
    for (auto &row : proof.query_positions_) {
        const auto cols = check_count(get_u32());
        row.reserve(cols);
        for (std::uint32_t c = 0; c < cols; ++c) {
            const auto idx = get_u64();
            if (idx > 100000000)
                throw std::runtime_error("transcript index out of range");
            row.push_back(static_cast<std::size_t>(idx));
        }
    }

    const auto qr_d1 = check_count(get_u32());
    proof.query_responses_.resize(qr_d1);
    for (auto &mat : proof.query_responses_) {
        const auto d2 = check_count(get_u32());
        mat.resize(d2);
        for (auto &row : mat) {
            const auto d3 = check_count(get_u32());
            row.reserve(d3);
            for (std::uint32_t c = 0; c < d3; ++c)
                row.push_back(get_field());
        }
    }

    const auto lp_rows = check_count(get_u32());
    proof.MT_leaf_positions_.resize(lp_rows);
    for (auto &row : proof.MT_leaf_positions_) {
        const auto cols = check_count(get_u32());
        row.reserve(cols);
        for (std::uint32_t c = 0; c < cols; ++c) {
            const auto idx = get_u64();
            if (idx > 100000000)
                throw std::runtime_error("transcript index out of range");
            row.push_back(static_cast<std::size_t>(idx));
        }
    }

    const auto mp_n = check_count(get_u32());
    proof.MT_set_membership_proofs_.resize(mp_n);
    for (auto &item : proof.MT_set_membership_proofs_) {
        const auto ah_n = check_count(get_u32());
        item.auxiliary_hashes.reserve(ah_n);
        for (std::uint32_t i = 0; i < ah_n; ++i)
            item.auxiliary_hashes.push_back(get_str());
        const auto rh_n = check_count(get_u32());
        item.randomness_hashes.reserve(rh_n);
        for (std::uint32_t i = 0; i < rh_n; ++i)
            item.randomness_hashes.push_back(get_str());
    }
    if (off != size)
        throw std::runtime_error("trailing bytes in Ligero binary proof");
    return proof;
}

Transcript read_transcript(const Json &value) {
    if (!value.is_object())
        throw std::runtime_error("unsupported Ligero proof format");
    const auto fmt = value.value("format", "");
    if (fmt == "pqkryvos-ligero-transcript-v2") {
        const auto buf = base64_decode(value.at("blob").get<std::string>());
        return read_transcript_bytes(buf.data(), buf.size());
    }
    if (fmt != "pqkryvos-ligero-transcript-v1")
        throw std::runtime_error("unsupported Ligero proof format");
    Transcript proof;
    proof.proof_of_work_ =
        from_hex(value.at("proof_of_work").get<std::string>());
    proof.total_depth_without_pruning =
        value.at("total_depth_without_pruning").get<std::size_t>();
    proof.prover_messages_ = read_fields2(value.at("prover_messages"));
    bounded_array(value.at("merkle_roots"), "Merkle roots");
    for (const auto &root : value.at("merkle_roots"))
        proof.MT_roots_.push_back(from_hex(root.get<std::string>()));
    proof.query_positions_ = read_sizes2(value.at("query_positions"));
    proof.query_responses_ = read_fields3(value.at("query_responses"));
    proof.MT_leaf_positions_ = read_sizes2(value.at("merkle_leaf_positions"));
    bounded_array(value.at("merkle_membership"), "Merkle proofs");
    for (const auto &entry : value.at("merkle_membership")) {
        libiop::merkle_tree_set_membership_proof<Hash> item;
        bounded_array(entry.at("auxiliary_hashes"), "Merkle auxiliary hashes");
        bounded_array(entry.at("randomness_hashes"),
                      "Merkle randomness hashes");
        for (const auto &hash : entry.at("auxiliary_hashes"))
            item.auxiliary_hashes.push_back(from_hex(hash.get<std::string>()));
        for (const auto &salt : entry.at("randomness_hashes"))
            item.randomness_hashes.push_back(from_hex(salt.get<std::string>()));
        proof.MT_set_membership_proofs_.push_back(std::move(item));
    }
    return proof;
}

/**
 * Spolocne parametre dokazovatela a overovatela.
 *
 * Popis: Pouziva soundness 128, 512-bitove BLAKE2b vystupy, nulovu
 * znalost a multiplikativnu kosetu.
 *
 * Navratova hodnota:
 * @return Rovnaka konfiguracia pre prove aj verify.
 */
libiop::ligero_snark_parameters<Field, Hash> parameters() {
    libiop::ligero_snark_parameters<Field, Hash> out;
    out.security_level_ = 128;
    out.LDT_reducer_soundness_type_ =
        libiop::LDT_reducer_soundness_type::optimistic_heuristic;
    out.height_width_ratio_ = 0.1f;
    if (const char *hw_env = std::getenv("PQVOTE_HW_RATIO")) {
        const float v = std::strtof(hw_env, nullptr);
        if (v > 0.01f && v <= 10.0f)
            out.height_width_ratio_ = v;
    }
    out.RS_extra_dimensions_ = 3;
    out.make_zk_ = true;
    out.domain_type_ = libiop::multiplicative_coset_type;
    auto bcs = libiop::default_bcs_params<Field, Hash>(
        libiop::blake2b_type, 128, 10);
    // Kniznica tuto hodnotu zdvojnasobi pre dlzku vystupu v bitoch.
    // Odovzdanie 2*kappa tak zabezpeci pozadovany 4*kappa-bitovy vystup.
    bcs.leafhasher_ = libiop::get_leafhash<Field, Hash>(
        libiop::blake2b_type, 256, 2);
    bcs.hashchain_ = libiop::get_hashchain<Field, Hash>(
        libiop::blake2b_type, 256);
    out.bcs_params_ = std::move(bcs);
    return out;
}

/**
 * Nacitanie JSON suboru s limitom 64 MiB.
 *
 * Popis: Pred parsovanim overi velkost suboru a potom format JSON.
 *
 * Parametre:
 * @param path - Cesta k vstupnemu suboru.
 *
 * Navratova hodnota:
 * @return Nacitany JSON obsah.
 */
Json read_json_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in || in.tellg() < 0 || in.tellg() > 64 * 1024 * 1024)
        throw std::runtime_error(
            "cannot read input file or file exceeds 64 MiB: " + path);
    in.seekg(0);
    Json value = Json::parse(in, nullptr, false);
    if (value.is_discarded())
        throw std::runtime_error("invalid JSON: " + path);
    return value;
}

/**
 * Zapis kompaktneho JSON vystupu.
 *
 * Popis: Prepise cielovy subor bez dodania dalsich poli.
 *
 * Parametre:
 * @param path - Cielova cesta.
 * @param value - Obsah JSON.
 */
void write_json_file(const std::string &path, const Json &value) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out || !(out << value.dump()))
        throw std::runtime_error("cannot write file: " + path);
}

/**
 * Nacitanie obvodu R1CS a jeho metadat.
 *
 * Popis: Overi limity poctov vstupov a podmienok a zhodu s logom Circom.
 *
 * Parametre:
 * @param constraints - JSON podmienky.
 * @param log - Log kompilacie.
 * @param r1cs - Vystupny obvod.
 * @param meta - Vystupne metadata obvodu.
 */
void parse_r1cs_binary(const std::string &path,
                       libiop::r1cs_constraint_system<Field> &r1cs,
                       const r1cs_metadata &meta) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
        throw std::runtime_error("cannot read binary r1cs: " + path);
    const auto sz = in.tellg();
    if (sz < 12)
        throw std::runtime_error("invalid binary r1cs size");
    in.seekg(0);
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    if (!in.read(reinterpret_cast<char *>(buf.data()), sz))
        throw std::runtime_error("failed reading binary r1cs");

    std::size_t off = 0;
    auto need = [&](std::size_t n) {
        if (off + n > buf.size())
            throw std::runtime_error("truncated binary r1cs");
    };
    auto u32 = [&]() -> std::uint32_t {
        need(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i)
            v |= static_cast<std::uint32_t>(buf[off++]) << (8 * i);
        return v;
    };
    auto u64 = [&]() -> std::uint64_t {
        need(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<std::uint64_t>(buf[off++]) << (8 * i);
        return v;
    };
    if (std::memcmp(buf.data(), "r1cs", 4) != 0)
        throw std::runtime_error("bad r1cs magic");
    off = 4;
    const auto version = u32();
    const auto num_sections = u32();
    if (version != 1)
        throw std::runtime_error("unsupported r1cs version");

    std::size_t header_off = 0, header_sz = 0;
    std::size_t constr_off = 0, constr_sz = 0;
    for (std::uint32_t s = 0; s < num_sections; ++s) {
        const auto stype = u32();
        const auto ssize = static_cast<std::size_t>(u64());
        need(ssize);
        if (stype == 1) {
            header_off = off;
            header_sz = ssize;
        } else if (stype == 2) {
            constr_off = off;
            constr_sz = ssize;
        }
        off += ssize;
    }
    if (header_sz < 36 || constr_off == 0)
        throw std::runtime_error("missing r1cs header or constraints section");

    off = header_off;
    const auto field_size = u32();
    if (field_size != 8)
        throw std::runtime_error("r1cs field size is not 64-bit");
    const auto prime = u64();
    if (prime != Field::modulus_u64)
        throw std::runtime_error("r1cs prime is not Goldilocks");
    const auto n_wires = u32();
    const auto n_pub_out = u32();
    const auto n_pub_in = u32();
    const auto n_prv_in = u32();
    (void)n_prv_in;
    const auto n_labels = u64();
    (void)n_labels;
    const auto n_constraints = u32();

    const std::size_t pub = static_cast<std::size_t>(n_pub_out) + n_pub_in;
    if (n_wires == 0 || pub + 1 > n_wires)
        throw std::runtime_error("invalid r1cs wire counts");
    const std::size_t aux = static_cast<std::size_t>(n_wires) - pub;
    if (pub != meta.primary_input_size || aux != meta.auxiliary_input_size ||
        n_constraints != meta.num_constraints)
        throw std::runtime_error("binary r1cs metadata mismatch");

    r1cs.primary_input_size_ = pub;
    r1cs.auxiliary_input_size_ = aux;
    r1cs.constraints_.clear();
    r1cs.constraints_.reserve(n_constraints);

    off = constr_off;
    const std::size_t constr_end = constr_off + constr_sz;
    auto read_lc = [&](libiop::linear_combination<Field> &lc) {
        const auto n_terms = u32();
        lc.terms.reserve(n_terms ? n_terms : 1);
        for (std::uint32_t t = 0; t < n_terms; ++t) {
            const auto wire = u32();
            const auto coeff = u64();
            if (wire >= n_wires || coeff >= Field::modulus_u64)
                throw std::runtime_error("invalid term in binary r1cs");
            lc.terms.emplace_back(
                libiop::linear_term<Field>{wire, Field(coeff)});
        }
        if (n_terms == 0)
            lc.terms.emplace_back(libiop::linear_term<Field>{0, Field(0)});
    };
    for (std::uint32_t c = 0; c < n_constraints; ++c) {
        libiop::linear_combination<Field> A, B, C;
        read_lc(A);
        read_lc(B);
        read_lc(C);
        r1cs.constraints_.emplace_back(std::move(A), std::move(B), std::move(C));
    }
    if (off != constr_end)
        throw std::runtime_error("trailing bytes in r1cs constraints section");
}

void load_r1cs(const std::string &constraints,
               const std::string &log,
               libiop::r1cs_constraint_system<Field> &r1cs,
               r1cs_metadata &meta) {
    const auto t0 = std::chrono::steady_clock::now();
    meta = parse_r1cs_log(log);
    if (meta.primary_input_size > 65536 ||
        meta.auxiliary_input_size > 1000000 || meta.num_constraints > 1000000)
        throw std::runtime_error("circuit metadata exceeds supported bounds");
    char magic[4]{};
    {
        std::ifstream probe(constraints, std::ios::binary);
        probe.read(magic, 4);
    }
    if (std::memcmp(magic, "r1cs", 4) == 0) {
        parse_r1cs_binary(constraints, r1cs, meta);
    } else {
        parse_r1cs_json<Field>(
            constraints, r1cs, meta.primary_input_size,
            meta.auxiliary_input_size);
    }
    if (r1cs.num_constraints() != meta.num_constraints)
        throw std::runtime_error(
            "constraint count does not match the Circom log");
    if (std::getenv("PQVOTE_PROFILE")) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        std::cerr << "[proof-profile] load_r1cs_ms=" << ms
                  << " constraints=" << r1cs.num_constraints() << "\n";
    }
}

/**
 * Dokaz s nulovou znalostou pre konkretne sukromne vstupy.
 *
 * Popis: Pred dokazovanim kontroluje splnenie R1CS. Ulozi transcript a
 * verejne vstupy s uvodnym retazcom 1.
 *
 * Proces:
 * 1. Prevezme pripravene verejne a sukromne priradenia toho isteho R1CS.
 * 2. Splnenie R1CS uz overil nativny generator.
 * 3. Pouzije spolocnu konfiguraciu a spusti Ligero dokazovatela.
 * 4. Ulozi transcript a verejne vstupy s konstantnym vodicom 1.
 *
 * Parametre:
 * @param r1cs - Skutocne podmienky a rozmery kompilovaneho obvodu.
 * @param primary - Verejne hodnoty bez uvodneho konstantneho vodica.
 * @param auxiliary - Sukromne hodnoty v poradi overovaneho R1CS.
 * @param proof_path - Vystupny dokaz.
 * @param public_path - Vystupne verejne hodnoty.
 */
void prove_assignment(const libiop::r1cs_constraint_system<Field> &r1cs,
                      const libiop::r1cs_primary_input<Field> &primary,
                      const libiop::r1cs_auxiliary_input<Field> &auxiliary,
                      const std::string &proof_path,
                      const std::string &public_path) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto config = parameters();
    auto proof = libiop::ligero_snark_prover<Field, Hash>(
        r1cs, primary, auxiliary, config);
    const auto t1 = std::chrono::steady_clock::now();
    write_json_file(proof_path, write_transcript(proof));
    Json public_values = Json::array({"1"});
    for (const auto &value : primary)
        public_values.push_back(field_text(value));
    write_json_file(public_path, public_values);
    if (std::getenv("PQVOTE_PROFILE")) {
        const auto lig =
            std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0)
                .count();
        const auto io = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t1)
                            .count();
        std::cerr << "[proof-profile] prove ligero_ms=" << lig
                  << " json_io_ms=" << io
                  << " omp_threads=" << omp_get_max_threads() << "\n";
    }
    std::cout << "Proof generated: " << proof.size_in_bytes()
              << " transcript bytes\n";
}

void prove_native(const std::string &constraints,
                  const std::string &log,
                  const std::string &symbols,
                  const std::string &inputs,
                  const std::string &proof_path,
                  const std::string &public_path) {
    libiop::r1cs_constraint_system<Field> r1cs;
    r1cs_metadata meta{};
    load_r1cs(constraints, log, r1cs, meta);
    const auto tw0 = std::chrono::steady_clock::now();
    const auto values = proof::native_assignment(r1cs, symbols, inputs);
    if (std::getenv("PQVOTE_PROFILE")) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - tw0)
                            .count();
        std::cerr << "[proof-profile] witness_ms=" << ms << "\n";
    }
    const auto split = values.begin() + meta.primary_input_size;
    const libiop::r1cs_primary_input<Field> primary(values.begin(), split);
    const libiop::r1cs_auxiliary_input<Field> auxiliary(split, values.end());
    prove_assignment(
        r1cs, primary, auxiliary, proof_path, public_path);
}

/**
 * Nezavisle overenie transcriptu bez sukromnych vstupov.
 *
 * Popis: Nacita obvod a verejne hodnoty a pouzije konfiguraciu z
 * parameters(). Aplikacnu kontrolu podpisu a obalky vykonava autorita.
 *
 * Proces:
 * 1. Nacita rovnaky obvod a iba verejnu cast vstupov.
 * 2. Obnovi transcript z JSON s kontrolou typov a velkostnych limitov.
 * 3. Pouzije rovnaku konfiguraciu ako dokazovatel a overi Ligero.
 * 4. Vypise a vrati vysledok; registraciu a podpis riesi autorita.
 *
 * Parametre:
 * @param constraints - JSON R1CS.
 * @param log - Log Circom.
 * @param public_path - Verejne vstupy.
 * @param proof_path - Transcript.
 *
 * Navratova hodnota:
 * @return true pre prijaty dokaz; false pri zamietnuti overovatelom.
 */
bool verify(const std::string &constraints,
            const std::string &log,
            const std::string &public_path,
            const std::string &proof_path) {
    libiop::r1cs_constraint_system<Field> r1cs;
    r1cs_metadata meta{};
    load_r1cs(constraints, log, r1cs, meta);
    libiop::r1cs_primary_input<Field> primary;
    libiop::r1cs_auxiliary_input<Field> no_auxiliary;
    parse_witness_json<Field>(
        public_path, meta.primary_input_size, 0, primary, no_auxiliary);
    const auto serialized = read_json_file(proof_path);
    auto proof = read_transcript(serialized);
    const auto config = parameters();
    const bool accepted = libiop::ligero_snark_verifier<Field, Hash>(
        r1cs, primary, proof, config);
    std::cout << "Proof verification: " << (accepted ? "true" : "false")
              << "\n";
    return accepted;
}

bool verify_batch(const std::string &constraints,
                  const std::string &log,
                  const std::string &batch_dir,
                  std::size_t count) {
    libiop::r1cs_constraint_system<Field> r1cs;
    r1cs_metadata meta{};
    load_r1cs(constraints, log, r1cs, meta);
    const auto config = parameters();
    const std::filesystem::path dir(batch_dir);

    const auto t0 = std::chrono::steady_clock::now();
    std::atomic<bool> all_ok{true};
    auto verify_one = [&](std::size_t i) {
        if (!all_ok.load(std::memory_order_relaxed))
            return;
        libiop::r1cs_primary_input<Field> primary;
        const auto pub_bin =
            dir / ("public_" + std::to_string(i) + ".bin");
        if (std::filesystem::exists(pub_bin)) {
            std::ifstream in(pub_bin, std::ios::binary | std::ios::ate);
            if (!in)
                throw std::runtime_error("cannot read binary public inputs");
            const auto sz = static_cast<std::size_t>(in.tellg());
            if (sz != meta.primary_input_size * sizeof(std::uint64_t))
                throw std::runtime_error("binary public inputs size mismatch");
            in.seekg(0);
            std::vector<std::uint64_t> vals(meta.primary_input_size);
            if (sz > 0 &&
                !in.read(reinterpret_cast<char *>(vals.data()),
                         static_cast<std::streamsize>(sz)))
                throw std::runtime_error("failed reading binary public inputs");
            primary.reserve(vals.size());
            for (const auto v : vals) {
                if (v >= Field::modulus_u64)
                    throw std::runtime_error("invalid binary field element");
                primary.emplace_back(v);
            }
        } else {
            libiop::r1cs_auxiliary_input<Field> no_auxiliary;
            parse_witness_json<Field>(
                (dir / ("public_" + std::to_string(i) + ".json")).string(),
                meta.primary_input_size,
                0,
                primary,
                no_auxiliary);
        }

        Transcript proof;
        const auto prf_bin =
            dir / ("proof_" + std::to_string(i) + ".bin");
        if (std::filesystem::exists(prf_bin)) {
            std::ifstream in(prf_bin, std::ios::binary | std::ios::ate);
            if (!in)
                throw std::runtime_error("cannot read binary proof");
            const auto sz = static_cast<std::size_t>(in.tellg());
            in.seekg(0);
            std::vector<std::uint8_t> buf(sz);
            if (sz > 0 &&
                !in.read(reinterpret_cast<char *>(buf.data()),
                         static_cast<std::streamsize>(sz)))
                throw std::runtime_error("failed reading binary proof");
            proof = read_transcript_bytes(buf.data(), buf.size());
        } else {
            const auto serialized = read_json_file(
                (dir / ("proof_" + std::to_string(i) + ".json")).string());
            proof = read_transcript(serialized);
        }

        if (!libiop::ligero_snark_verifier<Field, Hash>(
                r1cs, primary, proof, config)) {
            all_ok.store(false, std::memory_order_relaxed);
        }
    };

    if (count > 1) {
        omp_set_max_active_levels(1);
#pragma omp parallel for schedule(dynamic, 1)
        for (std::size_t i = 0; i < count; ++i) {
            try {
                verify_one(i);
            } catch (...) {
                all_ok.store(false, std::memory_order_relaxed);
            }
        }
    } else if (count == 1) {
        verify_one(0);
    }

    if (std::getenv("PQVOTE_PROFILE")) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        std::cerr << "[proof-profile] verify_batch(" << count
                  << ") total_ms=" << ms
                  << " omp_threads=" << omp_get_max_threads() << "\n";
    }
    if (!all_ok.load()) {
        std::cerr << "Batch proof verification failed\n";
        return false;
    }
    std::cout << "Batch proof verification (" << count << "): true\n";
    return true;
}
} // namespace

/**
 * Rozhranie prikazoveho riadka dokazoveho programu.
 *
 * Popis: Inicializuje Goldilocks a vyberie prove alebo verify podla
 * argumentov.
 *
 * Parametre:
 * @param argc - Pocet argumentov.
 * @param argv - Operacia a cesty k suborom.
 *
 * Navratova hodnota:
 * @return 0 pri uspechu, 1 pri odmietnuti alebo chybe, 2 pri zlom
 * pouziti.
 */
int main(int argc, char **argv) {
    try {
        libff::goldilocks_pp::init_public_params();
        if (argc == 8 && std::string(argv[1]) == "prove-native") {
            prove_native(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7]);
            return 0;
        }
        if (argc == 6 && std::string(argv[1]) == "verify")
            return verify(argv[2], argv[3], argv[4], argv[5]) ? 0 : 1;
        if (argc == 6 && std::string(argv[1]) == "verify-batch") {
            const auto count = std::stoull(argv[5]);
            return verify_batch(argv[2], argv[3], argv[4], count) ? 0 : 1;
        }
        std::cerr << "usage: pqvote-proof verify <constraints.json> "
                     "<compile.log> <public.json> <proof.json>\n"
                     "       pqvote-proof verify-batch <constraints.json> "
                     "<compile.log> <batch_dir> <count>\n"
                     "       pqvote-proof prove-native <constraints.json> "
                     "<compile.log> <symbols.sym> <inputs.json> "
                     "<proof.json> <public.json>\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "proof error: " << e.what() << "\n";
        return 1;
    }
}
