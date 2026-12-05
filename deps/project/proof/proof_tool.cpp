/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/proof_tool.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Rozhranie prikazoveho riadka pre tvorbu a overenie Ligero
 * transcriptov; prevod medzi JSON a typmi libiop nad polom Goldilocks.
 *
 * Vyuzite zdroje:
 * - PQKryvos: https://github.com/HicolasNuber/pqkryvos
 * - Circom: https://docs.circom.io/
 * - Clanok: https://eprint.iacr.org/2026/1004
 *
 * Podrobnosti: deps/project/docs/IMPLEMENTATION.md
 **********************************************************************/

#include "fast_goldilocks.hpp"
#include <libff/algebra/fields/goldilocks_pp.hpp>

#include "r1cs_json_parser.hpp"
#include "witness_json_parser.hpp"
#include "native_assignment.h"
#include "json.hpp"

#include <libiop/snark/ligero_snark.hpp>
#include <libiop/bcs/common_bcs_parameters.hpp>
#include <simdjson.h>

#include <fstream>
#include <algorithm>
#include <cstdint>
#include <iostream>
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
    std::ostringstream out;
    // Obidenie sukromneho clena operatora << pre pole v GCC 14.
    out << value.as_bigint();
    return out.str();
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
Json write_transcript(const Transcript &proof) {
    Json membership = Json::array();
    for (const auto &item : proof.MT_set_membership_proofs_) {
        Json hashes = Json::array(), randomness = Json::array();
        for (const auto &hash : item.auxiliary_hashes)
            hashes.push_back(to_hex(hash));
        for (const auto &salt : item.randomness_hashes)
            randomness.push_back(to_hex(salt));
        membership.push_back(
            {{"auxiliary_hashes", hashes}, {"randomness_hashes", randomness}});
    }
    Json roots = Json::array();
    for (const auto &root : proof.MT_roots_)
        roots.push_back(to_hex(root));
    return {{"format", "pqkryvos-ligero-transcript-v1"},
            {"proof_of_work", to_hex(proof.proof_of_work_)},
            {"total_depth_without_pruning", proof.total_depth_without_pruning},
            {"prover_messages", fields2(proof.prover_messages_)},
            {"merkle_roots", roots},
            {"query_positions", sizes2(proof.query_positions_)},
            {"query_responses", fields3(proof.query_responses_)},
            {"merkle_leaf_positions", sizes2(proof.MT_leaf_positions_)},
            {"merkle_membership", membership}};
}

/**
 * Obnova transcriptu z JSON spravy.
 *
 * Popis: Kontroluje format, typy a limity pri obnove binarnych struktur
 * libiop.
 *
 * Proces:
 * 1. Overi verziu formatu a nacita proof-of-work z hex zapisu.
 * 2. Obnovi spravy dokazovatela, korene a pozicie Merkle dotazov.
 * 3. Nacita odpovede dotazov ako prvky dokazoveho pola.
 * 4. Obnovi pomocne hashe a nahodnostne hashe dokazov prislusnosti.
 * 5. Vrati strukturu libiop; platnost samotneho dokazu overi verifier.
 *
 * Parametre:
 * @param value - Prijaty JSON objekt.
 *
 * Navratova hodnota:
 * @return Transcript pripraveny na overenie.
 */
Transcript read_transcript(const Json &value) {
    if (!value.is_object() ||
        value.value("format", "") != "pqkryvos-ligero-transcript-v1")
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
void load_r1cs(const std::string &constraints,
               const std::string &log,
               libiop::r1cs_constraint_system<Field> &r1cs,
               r1cs_metadata &meta) {
    meta = parse_r1cs_log(log);
    if (meta.primary_input_size > 65536 ||
        meta.auxiliary_input_size > 1000000 || meta.num_constraints > 1000000)
        throw std::runtime_error("circuit metadata exceeds supported bounds");
    parse_r1cs_json<Field>(
        constraints, r1cs, meta.primary_input_size, meta.auxiliary_input_size);
    if (r1cs.num_constraints() != meta.num_constraints)
        throw std::runtime_error(
            "constraint count does not match the Circom log");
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
    const auto config = parameters();
    auto proof = libiop::ligero_snark_prover<Field, Hash>(
        r1cs, primary, auxiliary, config);
    write_json_file(proof_path, write_transcript(proof));
    Json public_values = Json::array({"1"});
    for (const auto &value : primary)
        public_values.push_back(field_text(value));
    write_json_file(public_path, public_values);
    std::cout << "Proof generated: " << proof.size_in_bytes()
              << " transcript bytes\n";
}

/**
 * Tvorba dokazu z pomenovanych vstupov bez obrovskeho generovaneho C++.
 *
 * Proces: Jednoznacne dopocita pomocne vodice, overi kazdu podmienku
 * R1CS a potom spusti Ligero dokazovatela.
 * @param symbols - Mapa nazvov a indexov z kompilacie s --O0.
 * @param inputs - Sukromny JSON s presnymi vstupmi a vystupmi.
 * @param proof_path - Ciel verejneho transcriptu.
 * @param public_path - Ciel verejnych vstupov.
 */
void prove_native(const std::string &constraints,
                  const std::string &log,
                  const std::string &symbols,
                  const std::string &inputs,
                  const std::string &proof_path,
                  const std::string &public_path) {
    libiop::r1cs_constraint_system<Field> r1cs;
    r1cs_metadata meta{};
    load_r1cs(constraints, log, r1cs, meta);
    const auto values = proof::native_assignment(r1cs, symbols, inputs);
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
        std::cerr << "usage: pqvote-proof verify <constraints.json> "
                     "<compile.log> <public.json> <proof.json>\n"
                     "       pqvote-proof prove-native <constraints.json> "
                     "<compile.log> <symbols.sym> <inputs.json> "
                     "<proof.json> <public.json>\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "proof error: " << e.what() << "\n";
        return 1;
    }
}
