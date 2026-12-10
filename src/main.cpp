/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/main.cpp
 * Verzia: 0.4.1
 * Datum: 05.12.2026
 * Autor: Kamil Berecky
 *
 * Popis: Jednotny vstupny bod samostatnej aplikacie PQKryvos.
 * Ponuka slovenske terminalove menu bez diakritiky rozdelene na
 * volebny server, volebnu nastenku a klienta volica, aj CLI prepinace.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 **********************************************************************/

#include "client.h"
#include "crypto.h"
#include "pqkryvos.h"
#include "server.h"
#include "setup.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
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

/** Vypise prehlad prepinacov prikazoveho riadka po slovensky bez diakritiky. */
void print_usage() {
    std::cout
        << "Volebny system PQKryvos (samostatny spustitelny program)\n\n"
        << "Pouzitie:\n"
        << "  pqkryvos                     Interaktivne terminalove menu\n"
        << "  pqkryvos --demo [hidden|public] [c1,c2,...] [kandidati]\n"
        << "                               "
           "Kompletne lokalne demo (3 autority)\n"
        << "  pqkryvos --setup <dir> [volici] [hidden|public]\n"
        << "                               "
           "Priprava volieb a kompilacia obvodov\n"
        << "  pqkryvos --certs <dir>       "
           "Vygenerovanie ML-DSA-65 TLS certifikatov\n"
        << "  pqkryvos --node <artefakty> <kluce> <0|1|2> <port> "
           "<cert> <key>\n"
        << "                               "
           "Spustenie HTTPS autority alebo nastenky\n"
        << "  pqkryvos --client <artefakty> <create|create-cast|cast|"
           "finish|verify> ...\n"
        << "                               "
           "Operacie volica, uzavretie a overenie\n"
        << "  pqkryvos --help              Zobrazenie tejto napovedy\n";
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

/** Interaktivne nacita pocet (2..486) a mena kandidatov bez diakritiky. */
std::vector<std::string> prompt_candidates() {
    const auto count =
        std::stoul(prompt_line("Pocet kandidatov (2..486)", "3"));
    if (count < bdlop::min_choices || count > bdlop::max_choices)
        throw std::runtime_error("pocet kandidatov musi byt 2..486");
    std::vector<std::string> candidates;
    candidates.reserve(count);
    std::cout << "Zadajte mena kandidatov (bez diakritiky):\n";
    for (std::size_t i = 0; i < count; ++i) {
        const std::string fallback =
            (i < 26) ? (std::string("Kandidat ") + static_cast<char>('A' + i))
                     : ("Kandidat " + std::to_string(i));
        candidates.push_back(
            prompt_line("  Meno kandidata " + std::to_string(i), fallback));
    }
    return candidates;
}

/** Vypise zoznam kandidatov ulozenych v podpisanom manifeste volieb. */
void print_candidates(const pqkryvos::Protocol &protocol) {
    std::cout << "Kandidati volieb:\n";
    const auto count = protocol.choice_count();
    for (std::size_t i = 0; i < count; ++i) {
        std::string name = "Kandidat " + std::to_string(i);
        if (protocol.setup.contains("candidates") &&
            protocol.setup.at("candidates").is_array() &&
            i < protocol.setup.at("candidates").size()) {
            name = protocol.setup.at("candidates").at(i).get<std::string>();
        }
        std::cout << "  " << i << ") " << name << '\n';
    }
}

/** Rozparsuje zoznam volieb (napr. 1,3,1,0) a overi rozsah 0..choice_count-1. */
std::vector<std::size_t> parse_choices(const std::string &csv,
                                       std::size_t choice_count = 0) {
    std::vector<std::size_t> out;
    std::stringstream stream(csv);
    std::string token;
    while (std::getline(stream, token, ',')) {
        if (token.empty())
            continue;
        const auto value = std::stoul(token);
        if (choice_count > 0 && value >= choice_count)
            throw std::runtime_error("index kandidata je mimo povoleneho rozsahu");
        out.push_back(value);
    }
    if (out.empty())
        throw std::runtime_error("demo vyzaduje aspon jednu volbu");
    return out;
}

/**
 * Spusti vsetky tri HTTPS autority (vratane nastenky na 8540) v jednom procese.
 * Uzol 0 hostuje verejnu nastenku, uzly 1 a 2 sluzia na scitanie a kontrolu.
 */
void run_all_nodes_interactive(const std::filesystem::path &artifacts,
                               const std::filesystem::path &tls_dir) {
    std::atomic<bool> stop_nodes{false};
    std::atomic<bool> ready[3] = {false, false, false};
    std::vector<std::thread> threads;
    std::exception_ptr node_error;
    std::mutex error_lock;

    for (std::size_t idx = 0; idx < 3; ++idx) {
        const auto secrets =
            artifacts / "private" / ("node_" + std::to_string(idx));
        threads.emplace_back([&, idx, secrets]() {
            try {
                pqkryvos::server::run_node_server(
                    artifacts,
                    secrets,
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
                "nepodarilo sa spustit HTTPS uzly na portoch 8540..8542");

        std::cout
            << "\n=== Volebny server a verejna nastenka bezia ===\n"
            << "  Verejna nastenka (autorita 0): https://localhost:8540\n"
            << "  Scitacia autorita 1:           https://localhost:8541\n"
            << "  Scitacia autorita 2:           https://localhost:8542\n"
            << "  Priecinok volieb:              " << artifacts.string()
            << "\n\n"
            << "V druhom terminali spustite klienta (moznost 3) a "
               "odovzdajte hlasy.\n";

        while (true) {
            const auto cmd = prompt_line(
                "Zadajte 'ukoncit' pre spocitanie hlasov, alebo 'zastavit'",
                "ukoncit");
            if (cmd == "zastavit")
                break;
            if (cmd == "ukoncit") {
                pqkryvos::Protocol protocol(artifacts);
                const auto result_path = artifacts / "result.json";
                std::cout << "Uzavieram volby a generujem Ligero dokaz...\n";
                (void)pqkryvos::client::finish_and_save(
                    protocol,
                    tls_dir / "ca.pem",
                    artifacts / "private/authority.sk",
                    result_path);
                std::cout << "Overeny vysledok ulozeny do: "
                          << result_path.string() << '\n';
                break;
            }
        }
    } catch (...) {
        stop_all();
        throw;
    }
    stop_all();
}

/**
 * Spusti kompletne lokalne testovacie volby v pamati s tromi HTTPS uzlami.
 * @param public_tally - true pre verejne pocty, false pre skryte pocty.
 * @param choices - Tri volby kandidatov (0, 1 alebo 2).
 * @param candidates - Nazvy troch kandidatov.
 */
int run_demo(bool public_tally,
             const std::vector<std::size_t> &choices,
             const std::vector<std::string> &candidates = {
                 "Kandidat 0", "Kandidat 1", "Kandidat 2"}) {
    std::filesystem::path work;
#ifndef _WIN32
    std::string pattern = std::filesystem::is_directory("/dev/shm")
                              ? "/dev/shm/pqkryvos-demo-XXXXXX"
                              : "/tmp/pqkryvos-demo-XXXXXX";
    char *created = mkdtemp(pattern.data());
    if (!created)
        throw std::runtime_error("nepodarilo sa vytvorit docasny priecinok pre demo");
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
    std::cout << "\n=== PQKryvos lokalne demo volieb ===\n"
              << "Rezim vysledku: " << (public_tally ? "public" : "hidden")
              << "\n";
    pqkryvos::setup::prepare_election(
        artifacts, choices.size(), public_tally, candidates);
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
                "nepodarilo sa spustit HTTPS uzly na portoch 8540..8542");

        pqkryvos::Protocol protocol(artifacts);
        const auto ca = tls_dir / "ca.pem";
        for (std::size_t idx = 0; idx < choices.size(); ++idx) {
            std::ostringstream id;
            id << "voter-" << std::setw(3) << std::setfill('0') << (idx + 1);
            const std::string voter = id.str();
            std::cout << "Odovzdavam hlas pre " << voter << " -> "
                      << candidates[choices[idx]] << "...\n";
            pqkryvos::client::create_and_cast(
                protocol,
                voter,
                artifacts / "private/voters" / (voter + ".sk"),
                choices[idx],
                work / (voter + "-ballot.json"),
                ca,
                work / (voter + "-receipt.json"));
        }

        std::cout << "Uzavieram volby a generujem Ligero dokaz...\n";
        const auto result_path = work / "result.json";
        (void)pqkryvos::client::finish_and_save(
            protocol, ca, artifacts / "private/authority.sk", result_path);
        const auto verified = pqkryvos::client::verify_saved(
            protocol, result_path, work / "voter-001-receipt.json");
        std::cout << "Overeny JSON vysledok: " << verified.dump() << '\n';
        std::cout << "Demo uspesne skoncilo (rezim="
                  << (public_tally ? "public" : "hidden") << ").\n";
    } catch (...) {
        stop_all();
        throw;
    }
    stop_all();
    return 0;
}

/** Podmenu 1: Volebny server (priprava volieb, kandidati, autority). */
int menu_server() {
    std::cout
        << "\n--- Volebny server ---\n"
        << "1) Pripravit nove volby (kandidati, volici, rezim) a spustit\n"
        << "2) Spustit scitaciu autoritu samostatne (uzol 1 alebo 2)\n"
        << "3) Ukoncit bezace volby a spocitat hlasy (finish)\n"
        << "4) Spustit kompletne lokalne demo v jednom terminali\n"
        << "0) Spat\n";
    const auto choice = prompt_line("Vyberte moznost", "1");
    if (choice == "0")
        return 0;
    if (choice == "1") {
        const auto dir =
            std::filesystem::absolute(prompt_line("Priecinok volieb",
                                                  "volby-01"));
        const auto candidates = prompt_candidates();
        const auto voters =
            std::stoul(prompt_line("Pocet opravnenych volicov", "3"));
        std::cout << "Rezim vysledku:\n"
                  << "  1) Skryt pocty hlasov (hidden)\n"
                  << "  2) Zobrazit presne pocty hlasov (public)\n";
        const auto mode = prompt_line("Vyberte rezim", "1");
        const bool public_tally = (mode == "2" || mode == "public");
        pqkryvos::setup::prepare_election(
            dir, voters, public_tally, candidates);
        const auto tls_dir = dir / "tls";
        if (!std::filesystem::exists(tls_dir / "ca.pem")) {
            crypto::generate_dev_certs(tls_dir.string());
            std::cout << "Vygenerovane lokalne ML-DSA-65 TLS certifikaty v "
                      << tls_dir.string() << '\n';
        }
        const auto start = prompt_line(
            "Spustit teraz vsetky 3 autority a verejnu nastenku? (a/n)", "a");
        if (start == "a" || start == "A" || start == "y" || start == "Y")
            run_all_nodes_interactive(dir, tls_dir);
        return 0;
    }
    if (choice == "2") {
        const auto dir = std::filesystem::absolute(
            prompt_line("Priecinok volieb", "volby-01"));
        const auto idx =
            std::stoul(prompt_line("Index scitacej autority (1 alebo 2)", "1"));
        const auto port =
            std::stoi(prompt_line("HTTPS port", std::to_string(8540 + idx)));
        const auto secrets =
            dir / "private" / ("node_" + std::to_string(idx));
        const auto tls_dir = dir / "tls";
        pqkryvos::server::run_node_server(dir,
                                          secrets,
                                          idx,
                                          port,
                                          tls_dir / "server.pem",
                                          tls_dir / "server-key.pem");
        return 0;
    }
    if (choice == "3") {
        const auto dir = std::filesystem::absolute(
            prompt_line("Priecinok volieb", "volby-01"));
        const auto ca =
            prompt_line("CA certifikat PEM", (dir / "tls/ca.pem").string());
        const auto key = prompt_line(
            "Tajny kluc volebnej autority",
            (dir / "private/authority.sk").string());
        const auto out = prompt_line("Vystupny subor vysledku",
                                     (dir / "result.json").string());
        pqkryvos::Protocol protocol(dir);
        const auto verified =
            pqkryvos::client::finish_and_save(protocol, ca, key, out);
        std::cout << verified.dump() << '\n';
        return 0;
    }
    if (choice == "4") {
        const auto candidates = prompt_candidates();
        std::cout << "Rezim vysledku:\n"
                  << "  1) Skryt pocty hlasov (hidden)\n"
                  << "  2) Zobrazit presne pocty hlasov (public)\n";
        const auto mode = prompt_line("Vyberte rezim", "1");
        const bool public_tally = (mode == "2" || mode == "public");
        std::vector<std::size_t> choices = {1, 1, 0};
        std::cout << "Zadajte volby pre 3 volicov (0.."
                  << (candidates.size() - 1) << "):\n";
        for (std::size_t i = 0; i < 3; ++i) {
            const auto pick = prompt_line(
                "  voter-00" + std::to_string(i + 1),
                std::to_string(choices[i]));
            choices[i] = std::stoul(pick);
            if (choices[i] >= candidates.size())
                throw std::runtime_error(
                    "index kandidata je mimo povoleneho rozsahu");
        }
        return run_demo(public_tally, choices, candidates);
    }
    throw std::runtime_error("neznama volba v menu servera: " + choice);
}

/** Podmenu 2: Volebna nastenka (spustenie uzla 0 alebo kontrola stavu). */
int menu_board() {
    std::cout
        << "\n--- Volebna nastenka ---\n"
        << "1) Spustit verejnu nastenku (autorita 0 na porte 8540)\n"
        << "2) Zobrazit aktualny overeny stav verejnej nastenky\n"
        << "0) Spat\n";
    const auto choice = prompt_line("Vyberte moznost", "1");
    if (choice == "0")
        return 0;
    const auto dir = std::filesystem::absolute(
        prompt_line("Priecinok volieb", "volby-01"));
    const auto tls_dir = dir / "tls";
    if (choice == "1") {
        if (!std::filesystem::exists(tls_dir / "server.pem"))
            crypto::generate_dev_certs(tls_dir.string());
        std::cout << "Spustam verejnu nastenku na https://localhost:8540\n";
        pqkryvos::server::run_node_server(dir,
                                          dir / "private/node_0",
                                          0,
                                          8540,
                                          tls_dir / "server.pem",
                                          tls_dir / "server-key.pem");
        return 0;
    }
    if (choice == "2") {
        pqkryvos::Protocol protocol(dir);
        const auto ca =
            prompt_line("CA certifikat PEM", (tls_dir / "ca.pem").string());
        const auto url =
            protocol.setup.at("nodes").at(0).at("url").get<std::string>();
        const auto signed_board =
            pqkryvos::client::request(url, ca, "/v2/board");
        const auto board = pqkryvos::verify_object(
            signed_board, protocol.node_key(0, "sign_pk"), "board");
        std::cout << "\n=== Stav verejnej nastenky (podpis overeny) ===\n"
                  << "Faza volieb:      "
                  << board.at("phase").get<std::string>() << '\n'
                  << "Prijate hlasy:    " << board.at("ballots").size() << '\n'
                  << "Podane namietky:  " << board.at("complaints").size()
                  << '\n';
        for (std::size_t i = 0; i < board.at("ballots").size(); ++i) {
            std::cout << "  [" << i << "] volic: "
                      << board.at("ballots")[i]
                             .at("payload")
                             .at("voter")
                             .get<std::string>()
                      << '\n';
        }
        return 0;
    }
    throw std::runtime_error("neznama volba v menu nastenky: " + choice);
}

/** Podmenu 3: Klient / volic (vyber kandidata, hlasovanie, overenie). */
int menu_client() {
    std::cout << "\n--- Klient / volic ---\n"
              << "1) Odovzdat hlas (vyber kandidata a odoslanie na nastenku)\n"
              << "2) Overit konecny vysledok a potvrdenie volica\n"
              << "0) Spat\n";
    const auto choice = prompt_line("Vyberte moznost", "1");
    if (choice == "0")
        return 0;
    const auto dir = std::filesystem::absolute(
        prompt_line("Priecinok volieb", "volby-01"));
    pqkryvos::Protocol protocol(dir);
    if (choice == "1") {
        std::cout << "Opravneni volici:";
        for (const auto &[id, _] : protocol.setup.at("voters").items())
            std::cout << ' ' << id;
        std::cout << '\n';
        const auto voter = prompt_line("Identifikator volica", "voter-001");
        const auto key = prompt_line(
            "Tajny kluc volica",
            (dir / "private/voters" / (voter + ".sk")).string());
        print_candidates(protocol);
        const auto choice_count = protocol.choice_count();
        const auto pick = std::stoul(prompt_line(
            "Vyberte cislo kandidata (0.." +
                std::to_string(choice_count - 1) + ")",
            "0"));
        if (pick >= choice_count)
            throw std::runtime_error(
                "index kandidata je mimo povoleneho rozsahu");
        const auto data_dir = dir / "data";
        std::filesystem::create_directories(data_dir);
        const auto ballot = data_dir / (voter + "-ballot.json");
        const auto receipt = data_dir / (voter + "-receipt.json");
        const auto ca =
            prompt_line("CA certifikat PEM", (dir / "tls/ca.pem").string());
        std::cout << "Vytvaram hlas a Ligero dokaz platnosti...\n";
        pqkryvos::client::create_and_cast(
            protocol, voter, key, pick, ballot, ca, receipt);
        std::cout << "Hlas bol uspesne zaregistrovany na verejnej nastenke.\n"
                  << "Potvrdenie volica ulozene do: " << receipt.string()
                  << '\n';
        return 0;
    }
    if (choice == "2") {
        const auto res = prompt_line("Subor s vysledkom",
                                     (dir / "result.json").string());
        const auto rec =
            prompt_line("Potvrdenie volica (volitelne, Enter preskoci)");
        const auto verified = pqkryvos::client::verify_saved(
            protocol,
            res,
            rec.empty() ? std::nullopt : std::optional<pqkryvos::Path>(rec));
        std::cout << "Overeny JSON vysledok: " << verified.dump() << '\n';
        return 0;
    }
    throw std::runtime_error("neznama volba v klientskom menu: " + choice);
}

/** Hlavne 3-moznostne slovenske menu pri spusteni bez argumentov. */
int run_interactive_menu() {
    while (true) {
        std::cout
            << "\n=== Volebny system PQKryvos ===\n"
            << "1) Volebny server (priprava volieb, kandidati, autority)\n"
            << "2) Volebna nastenka (spustenie alebo stav nastenky)\n"
            << "3) Klient / volic (vyber kandidata, hlasovanie, overenie)\n"
            << "0) Koniec\n";
        const auto action = prompt_line("Vyberte moznost", "1");
        if (action == "0")
            return 0;
        if (action == "1") {
            menu_server();
        } else if (action == "2") {
            menu_board();
        } else if (action == "3") {
            menu_client();
        } else {
            std::cerr << "Neznama moznost: " << action << '\n';
        }
    }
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
                        "rezim dema musi byt hidden alebo public");
            }
            std::size_t choice_count = 0;
            if (argc >= 5) {
                choice_count = std::stoul(argv[4]);
                if (choice_count < bdlop::min_choices ||
                    choice_count > bdlop::max_choices)
                    throw std::runtime_error("pocet kandidatov musi byt 2..486");
            }
            if (argc >= 4)
                choices = parse_choices(argv[3], choice_count);
            if (choice_count == 0) {
                const auto max_choice =
                    *std::max_element(choices.begin(), choices.end());
                choice_count =
                    std::max<std::size_t>(bdlop::default_choices, max_choice + 1);
            }
            std::vector<std::string> candidates;
            candidates.reserve(choice_count);
            for (std::size_t i = 0; i < choice_count; ++i)
                candidates.push_back("Kandidat " + std::to_string(i));
            return run_demo(public_tally, choices, candidates);
        }
        if (mode == "--setup")
            return pqkryvos::setup::run_cli(argc - 1, argv + 1);
        if (mode == "--node")
            return pqkryvos::server::run_cli(argc - 1, argv + 1);
        if (mode == "--client")
            return pqkryvos::client::run_cli(argc - 1, argv + 1);
        if (mode == "--certs") {
            if (argc != 3) {
                std::cerr << "pouzitie: pqkryvos --certs <priecinok>\n";
                return 2;
            }
            crypto::generate_dev_certs(argv[2]);
            std::cout << "Vygenerovane ML-DSA-65 TLS certifikaty v " << argv[2]
                      << '\n';
            return 0;
        }
        std::cerr << "neznamy prepinac: " << mode << "\n\n";
        print_usage();
        return 2;
    } catch (const std::exception &error) {
        std::cerr << "chyba: " << error.what() << '\n';
        return 1;
    }
}
