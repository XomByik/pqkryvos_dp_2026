/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/protocol_setup.cpp
 * Verzia: 0.3.0
 * Datum: 16.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Generovanie verejnej matice BDLOP a instancii obvodov.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/

#include "bdlop.h"
#include "field_transform.h"
#include "mlkem_relation.h"
#include "pqkryvos.h"
#include "vote_types.h"
#include "json.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <iomanip>
#include <sstream>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
using json = nlohmann::json;

/**
 * Ulozenie verejnych parametrov ako desiatkovych retazcov.
 *
 * @param key - Verejna matica generovana kryptografickym zdrojom.
 * @param directory - Novy priecinok s parametrami.
 * Presne retazce zachovavaju 64 bitov aj pri spracovani mimo C++.
 */
void write_parameters(const bdlop::Key &key,
                      const std::filesystem::path &directory) {
    json values = json::array();
    for (const auto &row : key) {
        json columns = json::array();
        for (const auto &polynomial : row) {
            json coefficients = json::array();
            for (const auto value : polynomial)
                coefficients.push_back(std::to_string(value));
            columns.push_back(std::move(coefficients));
        }
        values.push_back(std::move(columns));
    }
    std::ofstream output(directory / "bdlop.json");
    output << json({{"scheme", "PQKryvos-BDLOP-Goldilocks-486-6"},
                    {"key", values}})
                  .dump();
    if (!output)
        throw std::runtime_error("cannot save BDLOP parameters");
}

/**
 * Zakodovanie verejnej matice ako konstant do kompilovaneho R1CS.
 * @param key - Presne tie iste parametre ako v bdlop.json.
 * @param directory - Priecinok generovanych instancii Circom.
 */
void write_circuits(const bdlop::Key &key,
                    const std::filesystem::path &directory,
                    bool parliament) {
    std::ofstream parameters(directory / "bdlop_parameters.circom");
    parameters << "pragma circom 2.2.3;\n"
                  "function commitmentKey() {\n"
                  "    var key[7][7][1024];\n";
    for (std::size_t row = 0; row < bdlop::rows; ++row)
        for (std::size_t column = 0; column < bdlop::dimension + 1; ++column) {
            std::vector<std::uint64_t> spectrum(1024);
            std::copy(key[row][column].begin(),
                      key[row][column].end(),
                      spectrum.begin());
            field::transform(spectrum);
            for (std::size_t i = 0; i < spectrum.size(); ++i)
                parameters << "    key[" << row << "][" << column << "][" << i
                           << "] = " << spectrum[i] << ";\n";
        }
    parameters << "    return key;\n}\n";
    if (!parameters)
        throw std::runtime_error("cannot save commitment circuit parameters");
    for (const auto *name : {"ballot", "result"}) {
        std::ofstream output(directory / (std::string(name) + ".circom"));
        output << "pragma circom 2.2.3;\ninclude "
               << json(std::string(PQVOTE_PROJECT_ROOT) +
                       "/deps/project/circuits/pqkryvos.circom")
                      .dump()
               << ";\ninclude \"bdlop_parameters.circom\";\n";
        if (std::string(name) == "ballot") {
            output << "component main {public [ballot_id]} = ";
            output << (parliament ? "FullParliamentBallot" : "FullBallot");
            output << "(commitmentKey());\n";
        } else if (parliament) {
            output << "component main {public [count, tally]} = "
                      "FullParliamentResult(commitmentKey());\n";
        } else {
            output << "component main {public [count]} = "
                      "FullResult(commitmentKey());\n";
        }
        if (!output)
            throw std::runtime_error("cannot save protocol circuit");
    }
}
/**
 * Verejne A a t pre dokaz dekriptovania konkretnej autority.
 * @param public_key - ML-KEM kluc tejto autority z manifestu.
 * @param node - Cislo autority, 0 az 2.
 * @param directory - Ciel generovanych konstant a obvodu.
 */
void write_decryption_circuit(std::string_view public_key,
                              std::size_t node,
                              const std::filesystem::path &directory) {
    const auto relation = mlkem::public_relation(public_key);
    const auto name = "dec_" + std::to_string(node);
    std::ofstream output(directory / (name + ".circom"));
    output << "pragma circom 2.2.3;\ninclude "
           << json(std::string(PQVOTE_PROJECT_ROOT) +
                   "/deps/project/circuits/mlkem_decryption.circom")
                  .dump()
           << ";\nfunction keyMatrix() {\n    var a[3][3][512];\n";
    for (std::size_t row = 0; row < 3; ++row)
        for (std::size_t column = 0; column < 3; ++column) {
            std::vector<std::uint64_t> spectrum(512);
            std::copy(relation.matrix[row][column].begin(),
                      relation.matrix[row][column].end(),
                      spectrum.begin());
            field::transform(spectrum);
            for (std::size_t i = 0; i < spectrum.size(); ++i)
                output << "    a[" << row << "][" << column << "][" << i
                       << "] = " << spectrum[i] << ";\n";
        }
    output << "    return a;\n}\nfunction keyValue() {\n"
              "    var t[3][256];\n";
    for (std::size_t row = 0; row < 3; ++row)
        for (std::size_t i = 0; i < 256; ++i)
            output << "    t[" << row << "][" << i
                   << "] = " << relation.value[row][i] << ";\n";
    output << "    return t;\n}\n"
              "component main {public [u, v, message_bits]} = "
              "CorrectDecryption(keyMatrix(), keyValue());\n";
    if (!output)
        throw std::runtime_error("cannot write decryption circuit");
}

/**
 * Vytvorenie troch autorit a pevneho zoznamu opravnenych volicov.
 *
 * Proces: Generuje nezavisle ML-KEM a ML-DSA kluce, ulozi tajne kluce
 * oddelene od verejnych udajov a pripravi tri obvody dekriptovania.
 * @param directory - Novy adresar, nesmie obsahovat existujuce volby.
 * @param voter_count - Velkost zoznamu, 1 az 1000.
 */
void write_roles(const std::filesystem::path &directory,
                 std::size_t voter_count,
                 bool parliament) {
    if (voter_count < 1 || voter_count > 1000)
        throw std::runtime_error("eligible voter count must be 1..1000");
    auto authority = crypto::generate_mldsa65();
    crypto::write_binary((directory / "private/authority.sk").string(),
                         authority.secret_key,
                         true);
    json draft = {{"version", "PQKRYVOS-2"},
                  {"election", vote::random_id()},
                  {"authority_pk", vote::hex(authority.public_key)},
                  {"nodes", json::array()},
                  {"voters", json::object()}};
    if (parliament) {
        draft["election_rules"] = {
            {"type", "slovak-nr-demo"},
            {"seats", 150},
            {"party_threshold_percent", 5},
            {"preference_limit", 4},
            {"preference_threshold_percent", 3},
            {"candidate_count_per_party", 150},
            {"parties", {"Strana A", "Strana B", "Strana C", "Strana D",
                         "Strana E"}}};
    }
    crypto::clear_secret(authority.secret_key);
    for (std::size_t node = 0; node < 3; ++node) {
        auto signing = crypto::generate_mldsa65();
        auto kem = crypto::generate_mlkem768();
        const auto secrets =
            directory / "private" / ("node_" + std::to_string(node));
        crypto::write_binary(
            (secrets / "sign.sk").string(), signing.secret_key, true);
        crypto::write_binary(
            (secrets / "kem.sk").string(), kem.secret_key, true);
        draft["nodes"].push_back(
            {{"sign_pk", vote::hex(signing.public_key)},
             {"kem_pk", vote::hex(kem.public_key)},
             {"url", "https://localhost:" + std::to_string(8540 + node)}});
        write_decryption_circuit(kem.public_key, node, directory);
        crypto::clear_secret(signing.secret_key);
        crypto::clear_secret(kem.secret_key);
    }
    for (std::size_t index = 1; index <= voter_count; ++index) {
        std::ostringstream id;
        id << "voter-" << std::setw(3) << std::setfill('0') << index;
        auto voter = crypto::generate_mldsa65();
        draft["voters"][id.str()] = vote::hex(voter.public_key);
        crypto::write_binary(
            (directory / "private/voters" / (id.str() + ".sk")).string(),
            voter.secret_key,
            true);
        crypto::clear_secret(voter.secret_key);
    }
    pqkryvos::write_json(directory / "setup-draft.json", draft);
}

/**
 * Podpis manifestu az po zostaveni vsetkych piatich obvodov.
 * @param directory - Draft, hotove obvody a kluce.
 * Predchadzajuci podpisany setup sa neprepise: ide o jednorazovu operaciu.
 */
void finalize(const std::filesystem::path &directory) {
    if (std::filesystem::exists(directory / "setup.json"))
        throw std::runtime_error("trusted setup is already finalized");
    auto draft = pqkryvos::read_json(directory / "setup-draft.json");
    draft["files"] = json::object();
    auto add = [&](const std::string &name) {
        draft["files"][name] =
            pqkryvos::digest(crypto::read_binary((directory / name).string()));
    };
    add("bdlop.json");
    for (const auto *name : {"ballot", "result", "dec_0", "dec_1", "dec_2"})
        for (const auto *suffix : {"_constraints.json", ".log", ".sym"})
            add(std::string(name) + suffix);
    const char *program = std::getenv("PQVOTE_NATIVE_PROOF");
    const auto binary = program ? std::filesystem::path(program)
                                : std::filesystem::path(PQVOTE_BUILD_DIR) /
                                      "native-proof-host/main/"
#ifdef _WIN32
                                      "pqvote-proof.exe";
#else
                                      "pqvote-proof";
#endif
    draft["proof_program_hash"] = pqkryvos::digest(
        crypto::read_binary(binary.string()));
    const char *additional = std::getenv("PQVOTE_ADDITIONAL_PROOF");
    if (additional && *additional) {
        draft["proof_program_hashes"] = json::array(
            {draft["proof_program_hash"],
             pqkryvos::digest(crypto::read_binary(additional))});
    }
    auto secret =
        crypto::read_binary((directory / "private/authority.sk").string());
    pqkryvos::write_json(directory / "setup.json",
                         pqkryvos::sign_object(draft, secret, "setup"));
    crypto::clear_secret(secret);
    std::cout << "Finalized signed setup and all circuit identities.\n";
}

/**
 * Replace only the trusted native verifier identity in a signed demo setup.
 * @param directory - Existing test election artifact directory.
 * @param verifier - Native proof executable used by this platform.
 * The authority signature and circuit manifest are checked before updating.
 */
void refresh_verifier(const std::filesystem::path &directory,
                      const std::filesystem::path &verifier) {
    const auto manifest_path = directory / "setup.json";
    auto manifest = pqkryvos::read_json(manifest_path);
    const auto public_key = vote::unhex(
        manifest.at("payload").at("authority_pk").get<std::string>());
    auto payload = pqkryvos::verify_object(
        manifest, public_key, "setup");
    const auto verifier_hash = pqkryvos::digest(
        crypto::read_binary(verifier.string()));

    if (payload.at("proof_program_hash") == verifier_hash &&
        !payload.contains("proof_program_hashes")) {
        std::cout << "Native verifier identity is already current.\n";
        return;
    }

    // Zachovaj kazdy podpisany hash obvodu. Obnova platformy nesmie
    // schvalit zmenene dokazove programy, parametre alebo obmedzenia.
    const auto &files = payload.at("files");
    if (!files.is_object() || files.empty())
        throw std::runtime_error("invalid protocol artifact manifest");
    for (const auto &[name, hash] : files.items()) {
        if (name.find('/') != std::string::npos ||
            name.find('\\') != std::string::npos ||
            name.find("..") != std::string::npos ||
            pqkryvos::digest(crypto::read_binary(
                (directory / name).string())) !=
                hash.get<std::string>())
            throw std::runtime_error("protocol artifact changed: " + name);
    }

    auto secret = crypto::read_binary(
        (directory / "private/authority.sk").string());
    payload["proof_program_hash"] = verifier_hash;
    payload.erase("proof_program_hashes");
    auto refreshed = pqkryvos::sign_object(payload, secret, "setup");
    crypto::clear_secret(secret);
    pqkryvos::verify_object(refreshed, public_key, "setup");

    pqkryvos::write_json(manifest_path, refreshed);
    std::cout << "Refreshed native verifier identity for this demo.\n";
}
} // namespace

/**
 * Priprava novej sady verejnych parametrov bez prepisania existujucej.
 * @param argc - Pocet argumentov, musi byt 2.
 * @param argv - Cielovy priecinok parametrov a obvodov.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri chybnom pouziti.
 */
int main(int argc, char **argv) {
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc == 3 && std::string(argv[1]) == "finalize") {
            finalize(std::filesystem::absolute(argv[2]));
            return 0;
        }
        if (argc == 4 && std::string(argv[1]) == "refresh-verifier") {
            refresh_verifier(std::filesystem::absolute(argv[2]),
                             std::filesystem::absolute(argv[3]));
            return 0;
        }
        if (argc < 2 || argc > 4) {
            std::cerr << "usage: vote-setup <new-artifact-directory> "
                         "[eligible-count] [parliament]\n"
                         "       vote-setup finalize <artifact-directory>\n"
                         "       vote-setup refresh-verifier "
                         "<artifact-directory> <proof-executable>\n";
            return 2;
        }
        const auto directory = std::filesystem::absolute(argv[1]);
        if (std::filesystem::exists(directory))
            throw std::runtime_error("parameter directory already exists");
        std::filesystem::create_directories(directory);
        const auto key = bdlop::generate_key();
        write_parameters(key, directory);
        const bool parliament = argc == 4 &&
                                std::string(argv[3]) == "parliament";
        if (argc == 4 && !parliament)
            throw std::runtime_error("unknown election profile");
        write_circuits(key, directory, parliament);
        write_roles(directory,
                    argc >= 3 ? std::stoul(argv[2]) : 3,
                    parliament);
        std::cout << "Created BDLOP parameters, roles and five circuits.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
