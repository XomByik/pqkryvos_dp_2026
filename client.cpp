/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: client.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Volic, koordinacia uzavretia a nezavisle overenie vysledku.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#include "client.h"
#include "vote_types.h"
#include "httplib.h"
#include <charconv>
#include <iostream>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
using namespace pqkryvos;

/** Parsovanie ciarkou oddeleneho zoznamu kandidatov bez ciastocnych hodnot. */
std::vector<std::size_t> parse_preferences(std::string_view text) {
    std::vector<std::size_t> values;
    if (text == "-")
        return values;
    std::size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find(',', start);
        const auto token = text.substr(
            start, end == std::string_view::npos
                       ? text.size() - start
                       : end - start);
        std::size_t value = 0;
        const auto parsed = std::from_chars(
            token.data(), token.data() + token.size(), value);
        if (token.empty() || parsed.ec != std::errc() ||
            parsed.ptr != token.data() + token.size())
            throw std::runtime_error("invalid candidate preference list");
        values.push_back(value);
        if (end == std::string_view::npos)
            break;
        start = end + 1;
    }
    return values;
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
    client.set_compress(true);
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
Json inspect_all(Protocol &protocol, const Path &ca, std::string_view secret) {
    const auto board_url =
        protocol.setup.at("nodes").at(0).at("url").get<std::string>();
    for (std::size_t round = 0; round <= 3 * protocol.setup.at("voters").size();
         ++round) {
        const auto snapshot = request(board_url, ca, "/v2/board");
        const auto board =
            verify_object(snapshot, protocol.node_key(0, "sign_pk"), "board");
        protocol.verify_board(board);
        Json acks = Json::array();
        bool changed = false;
        for (std::size_t node = 0; node < 3; ++node) {
            const auto inspection =
                request(protocol.setup.at("nodes")
                            .at(node)
                            .at("url")
                            .get<std::string>(),
                        ca,
                        "/v2/inspect",
                        administration(protocol, secret, "inspect", snapshot));
            for (const auto &complaint : inspection.at("complaints")) {
                // Nastenka sama overi podpis, dokaz a neplatnost otvorenia.
                request(board_url, ca, "/v2/complaints", complaint);
                changed = true;
            }
            if (changed)
                break;
            const auto ack = verify_object(inspection.at("ack"),
                                           protocol.node_key(node, "sign_pk"),
                                           "ack");
            if (ack.at("node") != node ||
                ack.at("board_hash") != board_digest(board))
                throw std::runtime_error("inspection ACK targets another set");
            acks.push_back(inspection.at("ack"));
        }
        if (!changed)
            return acks;
    }
    throw std::runtime_error("complaint processing did not converge");
}

/**
 * Uzavretie hlasovania az po verejny vysledok so skrytym poctom hlasov.
 *
 * Proces:
 * 1. Podpisom opravnenej autority ukonci prijimanie hlasov.
 * 2. Vybavi namietky a ziska tri ACK rovnakej nastenky.
 * 3. Uzavrie sadu, vyziada podpisane sifrovane agregaty pre autoritu 0.
 * 4. Autorita 0 overi agregaty a vytvori dokaz vysledku.
 * 5. Vrati verejny zaznam volajucemu na overenie pred ulozenim.
 */
Json finish(Protocol &protocol, const Path &ca, std::string_view secret) {
    const auto board_url =
        protocol.setup.at("nodes").at(0).at("url").get<std::string>();
    const auto initial = request(board_url,
                                 ca,
                                 "/v2/close",
                                 administration(protocol, secret, "close", {}));
    const auto phase = initial.at("payload").at("phase");
    Json sealed = initial;
    if (phase == "checking") {
        const auto acks = inspect_all(protocol, ca, secret);
        sealed = request(board_url,
                         ca,
                         "/v2/seal",
                         administration(protocol, secret, "seal", acks));
    }
    protocol.verify_sealed_board(sealed);
    // Retry po hotovom vysledku vrati rovnaky verejny zaznam.
    const auto existing =
        request(board_url, ca, "/v2/result", std::nullopt, true);
    if (!existing.is_null())
        return existing;
    Json aggregates = Json::array();
    for (std::size_t node = 0; node < 3; ++node)
        aggregates.push_back(request(
            protocol.setup.at("nodes").at(node).at("url").get<std::string>(),
            ca,
            "/v2/aggregate",
            administration(protocol, secret, "aggregate", sealed)));
    return request(
        board_url,
        ca,
        "/v2/prove-result",
        administration(protocol,
                       secret,
                       "prove-result",
                       {{"board", sealed}, {"aggregates", aggregates}}));
}
} // namespace

/**
 * CLI volica a verejneho overovatela; tajne kluce sa vzdy zadavaju explicitne.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri nespravnom pouziti.
 */
int main(int argc, char **argv) {
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc < 4) {
            std::cerr << "usage: vote-client <artifacts> create "
                         "<voter> <voter.sk> <choice> <ballot.json>\n"
                         "       vote-client <artifacts> create "
                         "<voter> <voter.sk> --parliament <party> "
                         "<candidate,candidate,...|-> <ballot.json>\n"
                         "       vote-client <artifacts> cast "
                         "<ca.pem> <ballot.json> <receipt.json>\n"
                         "       vote-client <artifacts> finish "
                         "<ca.pem> <authority.sk> <result.json>\n"
                         "       vote-client <artifacts> verify "
                         "<result.json> [receipt.json]\n";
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
            std::cout << "Ballot generated; awaiting board verification.\n";
        } else if (command == "create" && argc == 9 &&
                   std::string(argv[5]) == "--parliament") {
            auto secret = crypto::read_binary(argv[4]);
            const auto preferences = parse_preferences(argv[7]);
            const auto ballot = protocol.make_parliament_ballot(
                argv[3], secret, std::stoul(argv[6]), preferences);
            crypto::clear_secret(secret);
            write_json(std::filesystem::absolute(argv[8]), ballot);
            std::cout << "Parliamentary ballot generated.\n";
        } else if (command == "create-cast" && argc == 11 &&
                   std::string(argv[5]) == "--parliament") {
            const auto board = request(
                protocol.setup.at("nodes").at(0).at("url").get<std::string>(),
                argv[9], "/v2/board");
            const auto payload = verify_object(
                board, protocol.node_key(0, "sign_pk"), "board");
            if (payload.at("phase") != "voting")
                throw std::runtime_error("voting is closed");
            auto secret = crypto::read_binary(argv[4]);
            const auto ballot = protocol.make_parliament_ballot(
                argv[3], secret, std::stoul(argv[6]),
                parse_preferences(argv[7]));
            crypto::clear_secret(secret);
            write_json(std::filesystem::absolute(argv[8]), ballot);
            register_ballot(protocol, argv[9], ballot, argv[10]);
            std::cout << "Ballot registered on the signed bulletin board.\n";
        } else if (command == "cast" && argc == 6) {
            const auto ballot = read_json(argv[4]);
            register_ballot(protocol, argv[3], ballot, argv[5]);
            std::cout << "Ballot registered on the signed bulletin board.\n";
        } else if (command == "finish" && argc == 6) {
            auto secret = crypto::read_binary(argv[4]);
            const auto result = finish(protocol, argv[3], secret);
            crypto::clear_secret(secret);
            // Uloz az overeny zaznam a pouzi uz vypocitane zhrnutie.
            const auto verification = protocol.verify_result(result);
            write_json(std::filesystem::absolute(argv[5]), result);
            std::cout << verification.dump() << '\n';
        } else if (command == "verify" && (argc == 4 || argc == 5)) {
            const auto result = read_json(argv[3], 512 * 1024 * 1024);
            auto verification = protocol.verify_result(result);
            if (argc == 5)
                verification["receipt"] =
                    protocol.verify_receipt(read_json(argv[4]), result);
            std::cout << verification.dump() << '\n';
        } else {
            throw std::runtime_error("invalid protocol client arguments");
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "protocol client error: " << error.what() << '\n';
        return 1;
    }
}
