/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/main.cpp
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Jednotny vstupny bod samostatnej aplikacie PQKryvos.
 * Spaja pripravu volieb, certifikaty TLS, server autority, nastenku,
 * klienta a interaktivne terminalove menu bez externych skriptov.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: docs/USAGE.md
 **********************************************************************/

#include "client.h"
#include "crypto.h"
#include "pqkryvos.h"
#include "server.h"
#include "setup.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

/** Vypise prehlad prepinacov prikazoveho riadka bez diakritiky. */
void print_usage() {
    std::cout
        << "PQKryvos Post-Quantum Voting System (standalone)\n\n"
        << "Usage:\n"
        << "  pqkryvos                     Interactive terminal menu\n"
        << "  pqkryvos --demo [hidden|public] [c1,c2,c3]\n"
        << "                               Run full local 3-node voting demo\n"
        << "  pqkryvos --setup <dir> [voters] [hidden|public]\n"
        << "                               "
           "Generate setup and compile circuits\n"
        << "  pqkryvos --certs <dir>       Generate local ML-DSA-65 TLS certs\n"
        << "  pqkryvos --node <artifacts> <secret-dir> <0|1|2> <port> "
           "<cert> <key>\n"
        << "                               Start HTTPS authority/board node\n"
        << "  pqkryvos --client <artifacts> <create|create-cast|cast|"
           "finish|verify> ...\n"
        << "                               Run voter or verifier command\n"
        << "  pqkryvos --help              Show this help\n";
}

/** Nacita riadok zo standardneho vstupu s predvolenou hodnotou. */
std::string prompt_line(const std::string &label,
                        const std::string &fallback = "") {
    std::cout << label;
    if (!fallback.empty())
        std::cout << " [" << fallback << "]";
    std::cout << ": " << std::flush;
    std::string line;
    if (!std::getline(std::cin, line) || line.empty())
        return fallback;
    return line;
}

/** Rozparsuje zoznam volieb (napr. 1,1,0) a overi rozsah 0..2. */
std::vector<std::size_t> parse_choices(const std::string &csv) {
    std::vector<std::size_t> out;
    std::stringstream stream(csv);
    std::string token;
    while (std::getline(stream, token, ',')) {
        if (token.empty())
            continue;
        const auto value = std::stoul(token);
        if (value > 2)
            throw std::runtime_error("candidate index must be 0, 1, or 2");
        out.push_back(value);
    }
    if (out.size() != 3)
        throw std::runtime_error("demo requires exactly 3 voter choices");
    return out;
}

/**
 * Spusti kompletne lokalne testovacie volby v pamati s tromi HTTPS uzlami.
 *
 * Proces:
 * 1. Vytvori docasny pracovny priecinok v /dev/shm (alebo /tmp).
 * 2. Pripravi parametre, skompiluje obvody z RAM a vygeneruje TLS kluce.
 * 3. Spusti tri HTTPS autority (porty 8540..8542) v samostatnych vlaknach.
 * 4. Odovzda tri hlasy, uzavrie volby, overi vysledok a uctenku volica.
 * 5. Cisto zastavi servery a zmaze docasny pracovny priecinok.
 *
 * @param public_tally - true pre zobrazenie presnych poctov, false pre skrytie.
 * @param choices - Tri volby kandidatov (0, 1 alebo 2).
 */
int run_demo(bool public_tally, const std::vector<std::size_t> &choices) {
    std::filesystem::path work;
#ifndef _WIN32
    std::string pattern = std::filesystem::is_directory("/dev/shm")
                              ? "/dev/shm/pqkryvos-demo-XXXXXX"
                              : "/tmp/pqkryvos-demo-XXXXXX";
    char *created = mkdtemp(pattern.data());
    if (!created)
        throw std::runtime_error("cannot create temporary demo directory");
    work = created;
#else
    work = std::filesystem::temp_directory_path() /
           ("pqkryvos-demo-" + vote::random_id());
    std::filesystem::create_directories(work);
#endif

    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() {
            std::error_code ignored;
            std::filesystem::remove_all(dir, ignored);
        }
    } cleanup{work};

    const auto artifacts = work / "artifacts";
    const auto tls_dir = work / "tls";
    std::cout << "\n=== PQKryvos Local Voting Demo ===\n"
              << "Tally mode: " << (public_tally ? "public" : "hidden")
              << "\n";
    pqkryvos::setup::prepare_election(artifacts, 3, public_tally);
    crypto::generate_dev_certs(tls_dir.string());

    std::atomic<bool> stop_nodes{false};
    std::atomic<bool> ready[3] = {false, false, false};
    std::vector<std::thread> threads;
    std::exception_ptr node_error;
    std::mutex error_lock;

    for (std::size_t idx = 0; idx < 3; ++idx) {
        const auto node_dir = work / ("node_" + std::to_string(idx));
        std::filesystem::create_directories(node_dir);
        std::filesystem::copy_file(
            artifacts / "private" / ("node_" + std::to_string(idx)) / "sign.sk",
            node_dir / "sign.sk");
        std::filesystem::copy_file(
            artifacts / "private" / ("node_" + std::to_string(idx)) / "kem.sk",
            node_dir / "kem.sk");
        threads.emplace_back([&, idx, node_dir]() {
            try {
                pqkryvos::server::run_node_server(
                    artifacts,
                    node_dir,
                    idx,
                    8540 + static_cast<int>(idx),
                    tls_dir / "server.pem",
                    tls_dir / "server-key.pem",
                    &stop_nodes,
                    &ready[idx]);
            } catch (...) {
                std::lock_guard guard(error_lock);
                if (!node_error)
                    node_error = std::current_exception();
                stop_nodes.store(true);
            }
        });
    }

    auto stop_all = [&]() {
        stop_nodes.store(true);
        for (auto &t : threads) {
            if (t.joinable())
                t.join();
        }
    };

    try {
        for (int wait = 0; wait < 200; ++wait) {
            if (stop_nodes.load())
                break;
            if (ready[0].load() && ready[1].load() && ready[2].load())
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (node_error)
            std::rethrow_exception(node_error);
        if (!ready[0].load() || !ready[1].load() || !ready[2].load())
            throw std::runtime_error(
                "HTTPS nodes did not start on ports 8540..8542");

        pqkryvos::Protocol protocol(artifacts);
        const auto ca = tls_dir / "ca.pem";
        for (std::size_t idx = 0; idx < 3; ++idx) {
            const std::string voter = "voter-00" + std::to_string(idx + 1);
            std::cout << "Casting ballot for " << voter << " -> candidate "
                      << choices[idx] << "...\n";
            pqkryvos::client::create_and_cast(
                protocol,
                voter,
                artifacts / "private/voters" / (voter + ".sk"),
                choices[idx],
                work / (voter + "-ballot.json"),
                ca,
                work / (voter + "-receipt.json"));
        }

        std::cout << "Closing election and generating Ligero tally proof...\n";
        const auto result_path = work / "result.json";
        (void)pqkryvos::client::finish_and_save(
            protocol, ca, artifacts / "private/authority.sk", result_path);
        const auto verified = pqkryvos::client::verify_saved(
            protocol, result_path, work / "voter-001-receipt.json");
        std::cout << "Verified result JSON: " << verified.dump() << '\n';
        std::cout << "Demo passed cleanly (tally_mode="
                  << (public_tally ? "public" : "hidden") << ").\n";
    } catch (...) {
        stop_all();
        throw;
    }
    stop_all();
    return 0;
}

/** Spusti interaktivne terminalove menu pri spusteni bez argumentov. */
int run_interactive_menu() {
    std::cout << "=== PQKryvos Post-Quantum Voting System ===\n"
              << "1) Run full local voting demo\n"
              << "2) Prepare new election setup\n"
              << "3) Generate local ML-DSA-65 TLS certificates\n"
              << "4) Start authority/board HTTPS node\n"
              << "5) Cast a vote (create-cast)\n"
              << "6) Finish election and prove result\n"
              << "7) Verify saved election result\n"
              << "0) Exit\n";
    const auto action = prompt_line("Select option", "1");
    if (action == "0")
        return 0;
    if (action == "1") {
        std::cout << "Select result tally mode:\n"
                  << "  1) Hide candidate vote counts (hidden)\n"
                  << "  2) Show exact candidate vote counts (public)\n";
        const auto mode = prompt_line("Tally mode", "1");
        const bool public_tally = (mode == "2" || mode == "public");
        std::vector<std::size_t> choices = {1, 1, 0};
        std::cout << "Enter candidate choices (0, 1, or 2) for 3 voters:\n";
        for (std::size_t i = 0; i < 3; ++i) {
            const auto pick = prompt_line(
                "  voter-00" + std::to_string(i + 1),
                std::to_string(choices[i]));
            choices[i] = std::stoul(pick);
            if (choices[i] > 2)
                throw std::runtime_error("candidate index must be 0, 1, or 2");
        }
        return run_demo(public_tally, choices);
    }
    if (action == "2") {
        const auto dir = prompt_line("New artifact directory", "election-01");
        const auto voters = std::stoul(prompt_line("Eligible voters", "3"));
        const auto mode =
            prompt_line("Tally mode (hidden/public)", "hidden");
        pqkryvos::setup::prepare_election(dir, voters, mode == "public");
        return 0;
    }
    if (action == "3") {
        const auto dir = prompt_line("Certificate directory", "certs");
        crypto::generate_dev_certs(dir);
        std::cout << "Created local ML-DSA-65 CA and server certs in " << dir
                  << '\n';
        return 0;
    }
    if (action == "4") {
        const auto artifacts = prompt_line("Artifacts directory");
        const auto secrets = prompt_line("Node secret directory");
        const auto idx = std::stoul(prompt_line("Node index (0, 1, 2)", "0"));
        const auto port =
            std::stoi(prompt_line("HTTPS port", std::to_string(8540 + idx)));
        const auto cert = prompt_line("Server certificate PEM",
                                      "certs/server.pem");
        const auto key =
            prompt_line("Server key PEM", "certs/server-key.pem");
        pqkryvos::server::run_node_server(
            artifacts, secrets, idx, port, cert, key);
        return 0;
    }
    if (action == "5") {
        const auto artifacts = prompt_line("Artifacts directory");
        const auto voter = prompt_line("Voter ID", "voter-001");
        const auto key = prompt_line("Voter secret key");
        const auto choice = std::stoul(prompt_line("Candidate (0/1/2)", "1"));
        const auto ballot = prompt_line("Ballot output file", "ballot.json");
        const auto ca = prompt_line("CA certificate PEM", "certs/ca.pem");
        const auto receipt =
            prompt_line("Receipt output file", "receipt.json");
        pqkryvos::Protocol protocol(artifacts);
        pqkryvos::client::create_and_cast(
            protocol, voter, key, choice, ballot, ca, receipt);
        std::cout << "Ballot registered on the signed bulletin board.\n";
        return 0;
    }
    if (action == "6") {
        const auto artifacts = prompt_line("Artifacts directory");
        const auto ca = prompt_line("CA certificate PEM", "certs/ca.pem");
        const auto key = prompt_line("Authority secret key");
        const auto out = prompt_line("Result output file", "result.json");
        pqkryvos::Protocol protocol(artifacts);
        const auto verified =
            pqkryvos::client::finish_and_save(protocol, ca, key, out);
        std::cout << verified.dump() << '\n';
        return 0;
    }
    if (action == "7") {
        const auto artifacts = prompt_line("Artifacts directory");
        const auto res = prompt_line("Result file", "result.json");
        const auto rec = prompt_line("Receipt file (optional)");
        pqkryvos::Protocol protocol(artifacts);
        const auto verified = pqkryvos::client::verify_saved(
            protocol,
            res,
            rec.empty() ? std::nullopt : std::optional<pqkryvos::Path>(rec));
        std::cout << verified.dump() << '\n';
        return 0;
    }
    throw std::runtime_error("unknown menu option: " + action);
}

} // namespace

/**
 * Hlavny vstupny bod aplikacie PQKryvos.
 * @param argc - Pocet argumentov prikazoveho riadka.
 * @param argv - Pole argumentov.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri chybnom pouziti.
 */
int main(int argc, char **argv) {
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc == 1)
            return run_interactive_menu();
        const std::string mode = argv[1];
        if (mode == "--help" || mode == "-h") {
            print_usage();
            return 0;
        }
        if (mode == "--demo") {
            bool public_tally = false;
            std::vector<std::size_t> choices = {1, 1, 0};
            if (argc >= 3) {
                const std::string tally = argv[2];
                if (tally == "public")
                    public_tally = true;
                else if (tally != "hidden")
                    throw std::runtime_error(
                        "demo tally mode must be hidden or public");
            }
            if (argc >= 4)
                choices = parse_choices(argv[3]);
            return run_demo(public_tally, choices);
        }
        if (mode == "--setup")
            return pqkryvos::setup::run_cli(argc - 1, argv + 1);
        if (mode == "--node")
            return pqkryvos::server::run_cli(argc - 1, argv + 1);
        if (mode == "--client")
            return pqkryvos::client::run_cli(argc - 1, argv + 1);
        if (mode == "--certs") {
            if (argc != 3) {
                std::cerr << "usage: pqkryvos --certs <output-dir>\n";
                return 2;
            }
            crypto::generate_dev_certs(argv[2]);
            std::cout << "Created local ML-DSA-65 CA and server certs in "
                      << argv[2] << '\n';
            return 0;
        }
        std::cerr << "unknown option: " << mode << "\n\n";
        print_usage();
        return 2;
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
