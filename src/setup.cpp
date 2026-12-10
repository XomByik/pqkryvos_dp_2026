/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/setup.cpp
 * Verzia: 0.3.0
 * Datum: 16.11.2026
 * Autor: Kamil Berecky
 *
 * Popis: Generovanie verejnej matice BDLOP a instancii obvodov.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 **********************************************************************/

#include "setup.h"
#include "bdlop.h"
#include "mlkem_relation.h"
#include "pqkryvos.h"
#include "runtime_bundle.h"
#include "json.hpp"

#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <iomanip>
#include <sstream>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
extern char **environ;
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
                    const std::filesystem::path &circuits_dir,
                    bool public_tally,
                    std::size_t choice_count,
                    std::size_t voter_count) {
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
               << json((circuits_dir / "pqkryvos.circom").string()).dump()
               << ";\ninclude \"bdlop_parameters.circom\";\n";
        if (std::string(name) == "ballot") {
            output << "component main {public [ballot_id]} = "
                      "FullBallot(commitmentKey(), " << choice_count << ");\n";
        } else if (public_tally) {
            output << "component main {public [count]} = "
                      "FullPublicResult(commitmentKey(), " << choice_count
                   << ", " << voter_count << ");\n";
        } else {
            output << "component main {public [count]} = "
                      "FullResult(commitmentKey(), " << choice_count << ", "
                   << voter_count << ");\n";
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
                              const std::filesystem::path &directory,
                              const std::filesystem::path &circuits_dir) {
    const auto relation = mlkem::public_relation(public_key);
    const auto name = "dec_" + std::to_string(node);
    std::ofstream output(directory / (name + ".circom"));
    output << "pragma circom 2.2.3;\ninclude "
           << json((circuits_dir / "mlkem_decryption.circom").string()).dump()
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
                 const std::filesystem::path &circuits_dir,
                 std::size_t voter_count,
                 bool public_tally,
                 const std::vector<std::string> &candidates) {
    if (voter_count < 1 || voter_count > 1000)
        throw std::runtime_error("eligible voter count must be 1..1000");
    if (candidates.size() < bdlop::min_choices ||
        candidates.size() > bdlop::max_choices)
        throw std::runtime_error("candidate count must be 2..486");
    auto authority = crypto::generate_mldsa65();
    crypto::write_binary((directory / "private/authority.sk").string(),
                         authority.secret_key,
                         true);
    json draft = {{"version", "PQKRYVOS-2"},
                  {"election", vote::random_id()},
                  {"tally_mode", public_tally ? "public" : "hidden"},
                  {"choice_count", candidates.size()},
                  {"candidates", candidates},
                  {"authority_pk", vote::hex(authority.public_key)},
                  {"nodes", json::array()},
                  {"voters", json::object()}};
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
        write_decryption_circuit(
            kem.public_key, node, directory, circuits_dir);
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
 * Spusti vnoreny kompilator Circom z RAM nad jednym obvodom a ulozi log.
 * @param circom_bin - Cesta k vnorenej binarke Circom (/proc/self/fd/...).
 * @param library_dir - Priecinok rozbalenej kniznice circomlib v RAM.
 * @param directory - Priecinok artefaktov s .circom suborom.
 * @param name - Nazov obvodu (ballot, result, dec_0..2).
 */
void compile_circuit(const std::filesystem::path &circom_bin,
                     const std::filesystem::path &library_dir,
                     const std::filesystem::path &directory,
                     const std::string &name) {
#ifndef _WIN32
    const auto source = (directory / (name + ".circom")).string();
    const auto log_path = (directory / (name + ".log")).string();
    const auto out_dir = directory.string();
    const auto lib_dir = library_dir.string();
    const std::string opt =
        (name == "ballot" || name == "result") ? "--O1" : "--O0";

    std::vector<std::string> args = {circom_bin.string(),
                                     source,
                                     "--r1cs",
                                     "--sym",
                                     opt,
                                     "--prime",
                                     "goldilocks",
                                     "-l",
                                     lib_dir,
                                     "-o",
                                     out_dir};
    std::vector<char *> argv;
    argv.reserve(args.size() + 1);
    for (auto &arg : args)
        argv.push_back(arg.data());
    argv.push_back(nullptr);

    const int log_fd =
        open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (log_fd < 0)
        throw std::runtime_error("cannot open circuit log: " + log_path);
    posix_spawn_file_actions_t actions{};
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, log_fd, STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, log_fd, STDERR_FILENO);

    pid_t pid = 0;
    const int rc = posix_spawn(
        &pid, circom_bin.c_str(), &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(log_fd);
    if (rc != 0)
        throw std::runtime_error("cannot start embedded circom compiler");

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            throw std::runtime_error("waitpid failed for circom");
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const auto log = crypto::read_binary(log_path);
        throw std::runtime_error("circom failed for " + name + ":\n" + log);
    }
#else
    const auto source = (directory / (name + ".circom")).string();
    const auto log_path = (directory / (name + ".log")).string();
    const auto out_dir = directory.string();
    const auto lib_dir = library_dir.string();
    const std::string opt =
        (name == "ballot" || name == "result") ? "--O1" : "--O0";
    std::string cmd = "\"" + circom_bin.string() + "\" \"" + source +
                      "\" --r1cs --sym " + opt +
                      " --prime goldilocks -l \"" + lib_dir + "\" -o \"" +
                      out_dir + "\"";

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE log_handle = CreateFileA(log_path.c_str(),
                                    GENERIC_WRITE,
                                    FILE_SHARE_READ,
                                    &sa,
                                    CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    if (log_handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot open circuit log: " + log_path);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = log_handle;
    si.hStdError = log_handle;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessA(circom_bin.string().c_str(),
                                   cmd.data(),
                                   nullptr,
                                   nullptr,
                                   TRUE,
                                   CREATE_NO_WINDOW,
                                   nullptr,
                                   nullptr,
                                   &si,
                                   &pi);
    CloseHandle(log_handle);
    if (!ok)
        throw std::runtime_error("cannot start embedded circom compiler");

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code != 0) {
        const auto log = crypto::read_binary(log_path);
        throw std::runtime_error("circom failed for " + name + ":\n" + log);
    }
#endif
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
        for (const auto *suffix : {".r1cs", ".log", ".sym"})
            add(std::string(name) + suffix);
    const char *program = std::getenv("PQVOTE_NATIVE_PROOF");
    const auto binary = (program && *program)
                            ? std::filesystem::path(program)
                            : pqkryvos::bundle::proof_program_path();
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
    std::cout << "Podpisany manifest setup.json a identity obvodov su pripravene.\n";
}

/**
 * Obnovi iba identitu nativneho overovatela v podpisanom setupe.
 * @param directory - Existujuci priecinok artefaktov volieb.
 * @param verifier - Nativna binarka overovatela na tejto platforme.
 * Podpis autority aj hashe vsetkych obvodov sa pred zapisom overia.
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
        std::cout << "Identita nativneho overovatela je uz aktualna.\n";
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
    std::cout << "Identita nativneho overovatela bola obnovena.\n";
}
} // namespace

namespace pqkryvos::setup {

void prepare_election(const Path &directory,
                      std::size_t eligible_count,
                      bool public_tally,
                      const std::vector<std::string> &candidates) {
    if (candidates.size() < bdlop::min_choices ||
        candidates.size() > bdlop::max_choices)
        throw std::runtime_error("candidate count must be 2..486");
    const auto abs_dir = std::filesystem::absolute(directory);
    if (std::filesystem::exists(abs_dir))
        throw std::runtime_error("parameter directory already exists");
    std::filesystem::create_directories(abs_dir);
    pqkryvos::bundle::CircuitWorkspace workspace;
    const auto key = bdlop::generate_key();
    write_parameters(key, abs_dir);
    write_circuits(key,
                   abs_dir,
                   workspace.circuits_dir(),
                   public_tally,
                   candidates.size(),
                   eligible_count);
    write_roles(abs_dir,
                workspace.circuits_dir(),
                eligible_count,
                public_tally,
                candidates);
    const auto circom = pqkryvos::bundle::circom_program_path();
    std::vector<std::future<void>> jobs;
    std::mutex cout_mutex;
    for (const auto *name : {"ballot", "result", "dec_0", "dec_1", "dec_2"}) {
        jobs.push_back(std::async(std::launch::async, [&, name]() {
            {
                std::lock_guard<std::mutex> lk(cout_mutex);
                std::cout << "Kompilujem obvod " << name << "...\n";
            }
            compile_circuit(circom, workspace.library_dir(), abs_dir, name);
        }));
    }
    for (auto &job : jobs)
        job.get();
    finalize(abs_dir);
    std::cout << "Volby su pripravene v " << abs_dir.string()
              << " (rezim=" << (public_tally ? "public" : "hidden") << ").\n";
}

int run_cli(int argc, char **argv) {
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
        if (argc < 2 || argc > 5) {
            std::cerr << "pouzitie: pqkryvos --setup <novy-priecinok> "
                         "[pocet-volicov] [hidden|public] [pocet-kandidatov]\n"
                         "          pqkryvos --setup finalize <priecinok>\n";
            return 2;
        }
        const std::size_t voters = argc >= 3 ? std::stoul(argv[2]) : 3;
        bool public_tally = false;
        if (argc >= 4) {
            const std::string mode = argv[3];
            if (mode == "public" || mode == "--public-tally")
                public_tally = true;
            else if (mode != "hidden" && mode != "--hide-tally")
                throw std::runtime_error(
                    "tally mode must be hidden or public");
        }
        const std::size_t choice_count =
            argc == 5 ? std::stoul(argv[4]) : bdlop::default_choices;
        if (choice_count < bdlop::min_choices ||
            choice_count > bdlop::max_choices)
            throw std::runtime_error("candidate count must be 2..486");
        std::vector<std::string> candidates;
        candidates.reserve(choice_count);
        for (std::size_t i = 0; i < choice_count; ++i)
            candidates.push_back("Kandidat " + std::to_string(i));
        prepare_election(argv[1], voters, public_tally, candidates);
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "chyba pripravy volieb: " << error.what() << '\n';
        return 1;
    }
}

} // namespace pqkryvos::setup
