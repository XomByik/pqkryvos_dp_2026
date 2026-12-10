/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/client.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Volic, koordinacia uzavretia a nezavisle overenie vysledku.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 **********************************************************************/
#include "client.h"
#include "httplib.h"
#include <chrono>
#include <cstdlib>
#include <future>
#include <iostream>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
using namespace pqkryvos;

/** Vrati nazov kandidata z manifestu alebo predvoleny nazov. */
std::string candidate_label(const Protocol &protocol, std::size_t index) {
    if (protocol.setup.contains("candidates") &&
        protocol.setup.at("candidates").is_array() &&
        index < protocol.setup.at("candidates").size()) {
        return protocol.setup.at("candidates").at(index).get<std::string>();
    }
    return "Kandidat " + std::to_string(index);
}

/** Vypis prehladneho vysledku volieb po slovensky bez diakritiky. */
void print_result_summary(const Protocol &protocol,
                          const Json &verification) {
    const auto mode =
        verification.value("tally_mode", std::string("hidden"));
    std::cerr << "\n=== Vysledok volieb ===\n"
              << "Rezim vysledku: "
              << (mode == "public" ? "verejne pocty (public)"
                                   : "skryte pocty (hidden)")
              << '\n'
              << "Prijate hlasy:  " << verification.at("accepted_count") << '\n'
              << "Vyradene hlasy: " << verification.at("excluded_count")
              << '\n';
    if (mode == "public" && verification.contains("counts")) {
        const auto &counts = verification.at("counts");
        for (std::size_t i = 0; i < counts.size(); ++i)
            std::cerr << "  " << i << ") " << candidate_label(protocol, i)
                      << ": " << counts.at(i) << '\n';
    } else {
        std::cerr << "  Pocty kandidatov: skryte (tally-hiding)\n";
    }
    const auto &winners = verification.at("winners");
    std::cerr << "Vitaz(i):";
    bool any = false;
    for (std::size_t i = 0; i < winners.size(); ++i) {
        if (winners.at(i) == 1) {
            std::cerr << (any ? ", " : " ") << candidate_label(protocol, i);
            any = true;
        }
    }
    if (!any)
        std::cerr << " ziaden";
    std::cerr << "\n=======================\n";
}

} // namespace

namespace pqkryvos::client {

Json request(const std::string &url,
             const Path &ca,
             const std::string &path,
             const std::optional<Json> &body,
             bool allow_missing) {
    if (!url.starts_with("https://"))
        throw std::runtime_error("protocol transport requires HTTPS");
    httplib::Client client(url);
    crypto::configure_post_quantum_tls(
        static_cast<ssl_ctx_st *>(client.tls_context()));
    client.set_ca_cert_path(ca.string());
    client.enable_server_certificate_verification(true);
    client.enable_server_hostname_verification(true);
    client.set_connection_timeout(10, 0);
    client.set_read_timeout(600, 0);
    client.set_write_timeout(600, 0);
    client.set_payload_max_length(512 * 1024 * 1024);
    client.set_compress(false);
    const auto response =
        body ? client.Post(path, body->dump(), "application/json")
             : client.Get(path);
    if (!response)
        throw std::runtime_error("HTTPS request failed: " +
                                 httplib::to_string(response.error()));
    if (response->body.size() > 512 * 1024 * 1024)
        throw std::runtime_error("HTTPS response exceeds protocol byte limit");
    const auto decoded = Json::parse(response->body);
    if (response->status == 404 && allow_missing)
        return nullptr;
    if (response->status < 200 || response->status >= 300)
        throw std::runtime_error("server rejected request: " + decoded.dump());
    return decoded;
}

} // namespace pqkryvos::client

namespace {
using pqkryvos::client::request;

/** Overi prijatie hlasu a ulozi podpisane potvrdenie. */
void register_ballot(Protocol &protocol,
                     const Path &ca,
                     const Json &ballot,
                     const Path &receipt_path) {
    const auto receipt = request(
        protocol.setup.at("nodes").at(0).at("url").get<std::string>(),
        ca, "/v2/ballots", ballot);
    const auto accepted = verify_object(
        receipt, protocol.node_key(0, "sign_pk"), "receipt");
    if (accepted.at("ballot_hash") != digest(ballot.dump()) ||
        accepted.at("election") != protocol.setup.at("election") ||
        accepted.at("setup_hash") != protocol.setup_hash)
        throw std::runtime_error("receipt does not match submitted ballot");
    write_json(std::filesystem::absolute(receipt_path), receipt);
}

/** Podpis administracnej operacie viaze volby, setup, operaciu a cely obsah. */
Json administration(const Protocol &protocol,
                    std::string_view secret,
                    const std::string &operation,
                    const Json &data) {
    return sign_object({{"election", protocol.setup.at("election")},
                        {"setup_hash", protocol.setup_hash},
                        {"operation", operation},
                        {"data", data}},
                       secret,
                       "administration");
}

/**
 * Kontrola vsetkych autorit a vybavenie verejne dokazanych namietok.
 *
 * Proces: Nacita jednu podpisanu nastenku. Kazdy uzol preveri iba svoje
 * otvorenia. Po novej namietke znovu nacita zmeneny obsah a opakuje ACK,
 * kym vsetky tri podpisy nepatria k tej istej sade. Kazde opakovanie musi
 * pridat namietku, preto je pocet kol ohraniceny poctom hlasov.
 * @return Tri ACK v poradi uzlov 0,1,2.
 */
Json inspect_all(Protocol &protocol,
                 const Path &ca,
                 std::string_view secret,
                 const Json &initial_snapshot,
                 Json &latest_snapshot) {
    const auto board_url =
        protocol.setup.at("nodes").at(0).at("url").get<std::string>();
    for (std::size_t round = 0; round <= 3 * protocol.setup.at("voters").size();
         ++round) {
        const Json snapshot =
            (round == 0 && !initial_snapshot.is_null())
                ? initial_snapshot
                : request(board_url, ca, "/v2/board");
        const auto &board =
            verify_object(snapshot, protocol.node_key(0, "sign_pk"), "board");
        const auto admin_req =
            administration(protocol, secret, "inspect", snapshot);

        std::vector<std::future<Json>> node_futures;
        node_futures.reserve(3);
        for (std::size_t node = 0; node < 3; ++node) {
            const auto node_url =
                protocol.setup.at("nodes").at(node).at("url").get<std::string>();
            node_futures.push_back(std::async(
                std::launch::async,
                [node_url, &ca, &admin_req]() {
                    return request(node_url, ca, "/v2/inspect", admin_req);
                }));
        }
        std::vector<Json> inspections(3);
        for (std::size_t node = 0; node < 3; ++node)
            inspections[node] = node_futures[node].get();

        Json acks = Json::array();
        bool changed = false;
        const auto bhash = board_digest(board);
        for (std::size_t node = 0; node < 3; ++node) {
            const auto &inspection = inspections[node];
            for (const auto &complaint : inspection.at("complaints")) {
                // Nastenka sama overi podpis, dokaz a neplatnost otvorenia.
                request(board_url, ca, "/v2/complaints", complaint);
                changed = true;
            }
            if (!changed) {
                const auto &ack = verify_object(
                    inspection.at("ack"),
                    protocol.node_key(node, "sign_pk"),
                    "ack");
                if (ack.at("node") != node || ack.at("board_hash") != bhash)
                    throw std::runtime_error(
                        "inspection ACK targets another set");
                acks.push_back(inspection.at("ack"));
            }
        }
        if (!changed) {
            latest_snapshot = snapshot;
            return acks;
        }
    }
    throw std::runtime_error("complaint processing did not converge");
}

Json finish(Protocol &protocol, const Path &ca, std::string_view secret) {
    const bool profile = std::getenv("PQVOTE_PROFILE") != nullptr;
    auto now = []() { return std::chrono::steady_clock::now(); };
    auto ms = [](auto a, auto b) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a)
            .count();
    };
    const auto t0 = now();
    const auto board_url =
        protocol.setup.at("nodes").at(0).at("url").get<std::string>();
    const auto initial = request(board_url,
                                 ca,
                                 "/v2/close",
                                 administration(protocol, secret, "close", {}));
    const auto t_close = now();
    const auto phase = initial.at("payload").at("phase");
    Json sealed = initial;
    if (phase == "checking") {
        Json latest_snapshot;
        const auto acks =
            inspect_all(protocol, ca, secret, initial, latest_snapshot);
        const auto t_insp = now();
        const auto seal_resp = request(
            board_url,
            ca,
            "/v2/seal",
            administration(protocol, secret, "seal", acks));
        sealed = std::move(latest_snapshot);
        sealed["payload"]["phase"] = seal_resp.at("phase");
        sealed["payload"]["acks"] = seal_resp.at("acks");
        sealed["signature"] = seal_resp.at("signature");
        if (profile)
            std::cerr << "[profile] close=" << ms(t0, t_close)
                      << "ms inspect_all=" << ms(t_close, t_insp)
                      << "ms seal=" << ms(t_insp, now()) << "ms\n";
    }
    const auto t_sealed = now();
    // Retry po hotovom vysledku vrati rovnaky verejny zaznam.
    const auto existing =
        request(board_url, ca, "/v2/result", std::nullopt, true);
    if (!existing.is_null()) {
        protocol.verify_sealed_board(sealed);
        return existing;
    }
    auto verify_future = std::async(std::launch::async, [&]() {
        protocol.verify_sealed_board(sealed);
    });
    try {
        const auto &sealed_payload = sealed.at("payload");
        const auto agg_req = administration(
            protocol,
            secret,
            "aggregate",
            {{"board_hash", board_digest(sealed_payload)},
             {"acks", sealed_payload.at("acks")},
             {"board_signature", sealed.at("signature")}});
        std::vector<std::future<Json>> agg_futures;
        agg_futures.reserve(3);
        for (std::size_t node = 0; node < 3; ++node) {
            const auto node_url =
                protocol.setup.at("nodes").at(node).at("url").get<std::string>();
            agg_futures.push_back(std::async(
                std::launch::async,
                [node_url, &ca, &agg_req]() {
                    return request(node_url, ca, "/v2/aggregate", agg_req);
                }));
        }
        Json aggregates = Json::array();
        for (std::size_t node = 0; node < 3; ++node)
            aggregates.push_back(agg_futures[node].get());
        const auto t_agg = now();
        auto res = request(
            board_url,
            ca,
            "/v2/prove-result",
            administration(protocol,
                           secret,
                           "prove-result",
                           {{"board_signature", sealed.at("signature")},
                            {"aggregates", aggregates}}));
        verify_future.get();
        if (profile)
            std::cerr << "[profile] sealed_to_result=" << ms(t_sealed, now())
                      << "ms (agg_at=" << ms(t_sealed, t_agg) << "ms)\n";
        return res;
    } catch (...) {
        if (verify_future.valid())
            verify_future.wait();
        throw;
    }
}
} // namespace

namespace pqkryvos::client {

void create_and_cast(Protocol &protocol,
                     const std::string &voter,
                     const Path &voter_sk,
                     std::size_t choice,
                     const Path &ballot_out,
                     const Path &ca,
                     const Path &receipt_out) {
    const auto board = request(
        protocol.setup.at("nodes").at(0).at("url").get<std::string>(),
        ca,
        "/v2/board");
    const auto payload =
        verify_object(board, protocol.node_key(0, "sign_pk"), "board");
    if (payload.at("phase") != "voting")
        throw std::runtime_error("voting is closed");
    auto secret = crypto::read_binary(voter_sk.string());
    const auto ballot = protocol.make_ballot(voter, secret, choice);
    crypto::clear_secret(secret);
    write_json(std::filesystem::absolute(ballot_out), ballot);
    register_ballot(protocol, ca, ballot, receipt_out);
}

Json finish_and_save(Protocol &protocol,
                     const Path &ca,
                     const Path &authority_sk,
                     const Path &result_out) {
    auto secret = crypto::read_binary(authority_sk.string());
    const auto result = finish(protocol, ca, secret);
    crypto::clear_secret(secret);
    const auto verification = protocol.verify_result(result);
    write_json(std::filesystem::absolute(result_out), result);
    print_result_summary(protocol, verification);
    return verification;
}

Json verify_saved(Protocol &protocol,
                  const Path &result_path,
                  const std::optional<Path> &receipt_path) {
    const auto result = read_json(result_path, 512 * 1024 * 1024);
    auto verification = protocol.verify_result(result);
    if (receipt_path)
        verification["receipt"] =
            protocol.verify_receipt(read_json(*receipt_path), result);
    print_result_summary(protocol, verification);
    return verification;
}

int run_cli(int argc, char **argv) {
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc < 4) {
            std::cerr << "pouzitie: pqkryvos --client <artefakty> create "
                         "<volic> <volic.sk> <volba> <hlas.json>\n"
                         "          pqkryvos --client <artefakty> create-cast "
                         "<volic> <volic.sk> <volba> <hlas.json> "
                         "<ca.pem> <potvrdenie.json>\n"
                         "          pqkryvos --client <artefakty> cast "
                         "<ca.pem> <hlas.json> <potvrdenie.json>\n"
                         "          pqkryvos --client <artefakty> finish "
                         "<ca.pem> <authority.sk> <vysledok.json>\n"
                         "          pqkryvos --client <artefakty> verify "
                         "<vysledok.json> [potvrdenie.json]\n";
            return 2;
        }
        Protocol protocol(argv[1]);
        const std::string command = argv[2];
        if (command == "create" && argc == 7) {
            auto secret = crypto::read_binary(argv[4]);
            const auto ballot =
                protocol.make_ballot(argv[3], secret, std::stoul(argv[5]));
            crypto::clear_secret(secret);
            write_json(std::filesystem::absolute(argv[6]), ballot);
            std::cout << "Hlas bol vytvoreny a caka na overenie nastenkou.\n";
        } else if (command == "create-cast" && argc == 9) {
            create_and_cast(protocol,
                            argv[3],
                            argv[4],
                            std::stoul(argv[5]),
                            argv[6],
                            argv[7],
                            argv[8]);
            std::cout << "Hlas bol zaregistrovany na podpisanej verejnej nastenke.\n";
        } else if (command == "cast" && argc == 6) {
            const auto ballot = read_json(argv[4]);
            register_ballot(protocol, argv[3], ballot, argv[5]);
            std::cout << "Hlas bol zaregistrovany na podpisanej verejnej nastenke.\n";
        } else if (command == "finish" && argc == 6) {
            const auto verification =
                finish_and_save(protocol, argv[3], argv[4], argv[5]);
            std::cout << verification.dump() << '\n';
        } else if (command == "verify" && (argc == 4 || argc == 5)) {
            const std::optional<Path> receipt =
                argc == 5 ? std::optional<Path>(argv[4]) : std::nullopt;
            const auto verification = verify_saved(protocol, argv[3], receipt);
            std::cout << verification.dump() << '\n';
        } else {
            throw std::runtime_error("invalid protocol client arguments");
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "chyba klienta protokolu: " << error.what() << '\n';
        return 1;
    }
}

} // namespace pqkryvos::client
