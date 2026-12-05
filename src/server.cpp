/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/server.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: HTTPS autorita, spolocna nastenka a uzavretie PQKryvos.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/
#include "mlkem_relation.h"
#include "pqkryvos.h"
#include "httplib.h"
#include <openssl/crypto.h>
#include <iostream>
#include <mutex>
#include <utility>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace pqkryvos {

/**
 * Jedna autorita vlastni iba svoj podpisovy a dekapsulacny kluc.
 * Autorita 0 navyse hostuje verejnu nastenku. Vsetky zapisy su serialne
 * pod zamkom, najprv atomicky na disk a az potom do aktivneho stavu.
 */
class Node {
public:
    Protocol protocol;
    std::size_t index;
    std::string sign_secret;
    std::string kem_secret;
    mlkem::SecretRelation kem_relation;
    Path state_path;
    Json state;
    std::mutex mutex;

    Node(const Path &artifacts, const Path &secrets, std::size_t node);
    ~Node();

    void save(Json next);
    Json administrative(const Json &request, std::string_view operation);
    Json inspect(const Json &signed_board);
    Json aggregate(const Json &signed_board);
    Json result(const Json &data);
};

namespace board {
namespace {
Json receipt(const Node &node, const Json &record, std::size_t position) {
    return sign_object({{"election", node.protocol.setup.at("election")},
                        {"setup_hash", node.protocol.setup_hash},
                        {"ballot_id", record.at("payload").at("ballot_id")},
                        {"ballot_hash", digest(record.dump())},
                        {"position", position}},
                       node.sign_secret,
                       "receipt");
}
} // namespace

Json snapshot(const Node &node) {
    if (node.index != 0)
        throw std::runtime_error("this trustee does not host the board");
    return sign_object(node.state.at("board"), node.sign_secret, "board");
}

Json close(Node &node) {
    if (node.index != 0)
        throw std::runtime_error("close must target the bulletin board");
    if (node.state.at("board").at("phase") == "voting") {
        auto next = node.state;
        next["board"]["phase"] = "checking";
        node.save(std::move(next));
    }
    return snapshot(node);
}

Json cast(Node &node, const Json &record) {
    if (node.index != 0)
        throw std::runtime_error("submit ballots to the bulletin board");
    const auto ballot = node.protocol.verify_ballot(record);
    const auto &records = node.state.at("board").at("ballots");
    for (std::size_t position = 0; position < records.size(); ++position)
        if (records[position].at("payload").at("voter") ==
            ballot.at("voter")) {
            if (records[position] != record)
                throw std::runtime_error(
                    "eligible voter already cast a ballot");
            return receipt(node, record, position);
        }
    if (node.state.at("board").at("phase") != "voting")
        throw std::runtime_error("voting is closed");
    auto next = node.state;
    const auto position = records.size();
    next["board"]["ballots"].push_back(record);
    // Rezerva pre dokaz vysledku a duplikovany snapshot v lokalnom stave.
    if (next.at("board").dump().size() > 384 * 1024 * 1024)
        throw std::runtime_error(
            "bulletin board exceeds demo byte capacity");
    node.protocol.verify_board(next.at("board"));
    node.save(std::move(next));
    return receipt(node, record, position);
}

Json complain(Node &node, const Json &complaint) {
    if (node.index != 0 || node.state.at("board").at("phase") != "checking")
        throw std::runtime_error("board does not accept complaints now");
    auto next = node.state;
    const auto &target = complaint.at("payload");
    for (const auto &prior : next.at("board").at("complaints"))
        if (prior.at("payload").at("ballot_id") == target.at("ballot_id") &&
            prior.at("payload").at("node") == target.at("node")) {
            for (const auto &ballot : next.at("board").at("ballots"))
                if (ballot.at("payload").at("ballot_id") ==
                    target.at("ballot_id"))
                    node.protocol.verify_complaint(complaint, ballot);
            return {{"accepted", true}, {"retry", true}};
        }
    next["board"]["complaints"].push_back(complaint);
    node.protocol.verify_board(next.at("board"));
    node.save(std::move(next));
    return {{"accepted", true}, {"retry", false}};
}

Json seal(Node &node, const Json &acks) {
    if (node.index != 0 || node.state.at("board").at("phase") != "checking")
        throw std::runtime_error("board cannot be sealed in this phase");
    auto next = node.state;
    next["board"]["phase"] = "sealed";
    next["board"]["acks"] = acks;
    node.protocol.verify_sealed_board(
        sign_object(next.at("board"), node.sign_secret, "board"));
    node.save(std::move(next));
    return snapshot(node);
}
} // namespace board

namespace {

/** AAD interneho agregatu zviazane s uzavretym obsahom nastenky. */
std::string aggregate_aad(const Protocol &protocol,
                          std::string_view hash,
                          std::size_t node) {
    return Json({"PQKRYVOS-2/aggregate",
                 protocol.setup.at("election"),
                 protocol.setup_hash,
                 hash,
                 node,
                 0})
        .dump();
}

} // namespace

Node::Node(const Path &artifacts, const Path &secrets, std::size_t node)
        : protocol(artifacts), index(node),
          sign_secret(crypto::read_binary((secrets / "sign.sk").string())),
          kem_secret(crypto::read_binary((secrets / "kem.sk").string())),
          state_path(secrets / "protocol-state.json.zst") {
    if (node >= 3 || !crypto::verify_ml_dsa65(
                         protocol.node_key(node, "sign_pk"),
                         "key-check",
                         crypto::sign_ml_dsa65(sign_secret, "key-check")))
        throw std::runtime_error("node signing key does not match setup");
    if (kem_secret.size() != 2400 ||
        kem_secret.substr(1152, 1184) != protocol.node_key(node, "kem_pk"))
        throw std::runtime_error("node KEM key does not match setup");
    kem_relation = mlkem::secret_relation(
        mlkem::public_relation(protocol.node_key(node, "kem_pk")),
        kem_secret);
    const auto fresh_board =
        Json({{"election", protocol.setup.at("election")},
              {"setup_hash", protocol.setup_hash},
              {"phase", "voting"},
              {"ballots", Json::array()},
              {"complaints", Json::array()},
              {"acks", Json::array()}});
    state = {{"setup_hash", protocol.setup_hash}, {"board", fresh_board}};
    const auto saved = std::filesystem::exists(state_path)
                           ? state_path : secrets / "protocol-state.json";
    if (std::filesystem::exists(saved)) {
        state = read_json(saved, 1024 * 1024 * 1024);
        if (state.at("setup_hash") != protocol.setup_hash)
            throw std::runtime_error(
                "saved state belongs to another setup");
        protocol.verify_board(state.at("board"));
        if (state.contains("result"))
            protocol.verify_result(state.at("result"));
    }
}

Node::~Node() {
    crypto::clear_secret(sign_secret);
    crypto::clear_secret(kem_secret);
    OPENSSL_cleanse(&kem_relation, sizeof(kem_relation));
}

void Node::save(Json next) {
    write_json(state_path, next);
    state = std::move(next);
}

Json Node::administrative(const Json &request, std::string_view operation) {
    const auto payload = verify_object(
        request,
        vote::unhex(protocol.setup.at("authority_pk").get<std::string>()),
        "administration");
    if (payload.at("election") != protocol.setup.at("election") ||
        payload.at("setup_hash") != protocol.setup_hash ||
        payload.at("operation") != operation)
        throw std::runtime_error("administrative request context mismatch");
    return payload.at("data");
}

Json Node::inspect(const Json &signed_board) {
    const auto current = verify_object(
        signed_board, protocol.node_key(0, "sign_pk"), "board");
    if (current.at("phase") != "checking" || state.contains("sealed_hash"))
        throw std::runtime_error("inspection is unavailable in this phase");
    const auto excluded = protocol.verify_board(current);
    if (index == 0 &&
        board_digest(current) != board_digest(state.at("board")))
        throw std::runtime_error("inspection snapshot is stale");
    Opening aggregate;
    Json complaints = Json::array();
    for (const auto &record : current.at("ballots")) {
        const auto &ballot = record.at("payload");
        if (excluded.contains(ballot.at("ballot_id").get<std::string>()))
            continue;
        bool valid = false;
        Opening opening;
        try {
            const auto envelope = decode_envelope(
                ballot.at("parts").at(index).at("envelope"));
            const auto decoded = mlkem::decrypt_relation(
                kem_relation,
                mlkem::cipher_relation(envelope.kem_ciphertext));
            const auto clear = crypto::open_disclosed_mlkem768(
                protocol.node_key(index, "kem_pk"),
                envelope,
                ballot_aad(ballot, index),
                decoded.message);
            if (!clear)
                throw std::runtime_error("invalid FO or GCM ciphertext");
            opening = decode_opening(Json::parse(*clear), 1);
            valid = bdlop::commit(protocol.commitment_key,
                                  opening.message,
                                  opening.randomness) ==
                    decode_commitment(
                        ballot.at("parts").at(index).at("commitment"));
        } catch (const std::exception &) {
            valid = false;
        }
        if (!valid)
            complaints.push_back(protocol.make_complaint(
                record, index, kem_secret, sign_secret));
        else
            accumulate(aggregate, opening);
    }
    if (!complaints.empty())
        return {{"complaints", complaints}};
    const auto hash = board_digest(current);
    const auto count = current.at("ballots").size() - excluded.size();
    if (bdlop::commit(protocol.commitment_key,
                      aggregate.message,
                      aggregate.randomness) !=
        aggregate_commitment(current, excluded, static_cast<int>(index)))
        throw std::runtime_error(
            "local aggregate does not match commitments");
    const auto ack =
        sign_object({{"election", protocol.setup.at("election")},
                     {"setup_hash", protocol.setup_hash},
                     {"node", index},
                     {"board_hash", hash},
                     {"accepted_count", count}},
                    sign_secret,
                    "ack");
    auto next = state;
    next["inspection"] = {{"board_hash", hash},
                          {"opening", encode_opening(aggregate)},
                          {"ack", ack}};
    save(std::move(next));
    return {{"complaints", complaints}, {"ack", ack}};
}

Json Node::aggregate(const Json &signed_board) {
    const auto sealed = protocol.verify_sealed_board(signed_board);
    const auto hash = board_digest(sealed);
    if (!state.contains("inspection") ||
        state.at("inspection").at("board_hash") != hash)
        throw std::runtime_error("trustee did not inspect this sealed set");
    const auto opening =
        decode_opening(state.at("inspection").at("opening"), 1000);
    const auto envelope =
        crypto::seal_ml_kem768(protocol.node_key(0, "kem_pk"),
                               Json({{"opening", encode_opening(opening)},
                                     {"board_hash", hash},
                                     {"node", index}})
                                   .dump(),
                               aggregate_aad(protocol, hash, index));
    auto next = state;
    next["sealed_hash"] = hash;
    save(std::move(next));
    return sign_object({{"election", protocol.setup.at("election")},
                        {"setup_hash", protocol.setup_hash},
                        {"node", index},
                        {"board_hash", hash},
                        {"envelope", encode_envelope(envelope)}},
                       sign_secret,
                       "aggregate");
}

Json Node::result(const Json &data) {
    if (index != 0)
        throw std::runtime_error(
            "only designated trustee can prove results");
    const auto &signed_board = data.at("board");
    const auto sealed = protocol.verify_sealed_board(signed_board);
    const auto excluded = protocol.verify_board(sealed);
    const auto hash = board_digest(sealed);
    if (hash != board_digest(state.at("board")) ||
        state.at("board").at("phase") != "sealed" ||
        data.at("aggregates").size() != 3)
        throw std::runtime_error(
            "result request has a different sealed set");
    Opening total;
    for (std::size_t node = 0; node < 3; ++node) {
        const auto part = verify_object(data.at("aggregates").at(node),
                                        protocol.node_key(node, "sign_pk"),
                                        "aggregate");
        if (part.at("election") != protocol.setup.at("election") ||
            part.at("setup_hash") != protocol.setup_hash ||
            part.at("node") != node || part.at("board_hash") != hash)
            throw std::runtime_error("aggregate context mismatch");
        const auto clear =
            crypto::open_ml_kem768(kem_secret,
                                   decode_envelope(part.at("envelope")),
                                   aggregate_aad(protocol, hash, node));
        const auto payload = Json::parse(clear);
        if (payload.at("node") != node || payload.at("board_hash") != hash)
            throw std::runtime_error(
                "encrypted aggregate context mismatch");
        const auto opening = decode_opening(payload.at("opening"), 1000);
        if (bdlop::commit(protocol.commitment_key,
                          opening.message,
                          opening.randomness) !=
            aggregate_commitment(sealed, excluded, static_cast<int>(node)))
            throw std::runtime_error(
                "trustee aggregate fails commitment check");
        accumulate(total, opening);
    }
    const auto result =
        protocol.make_result(signed_board, total, sign_secret);
    protocol.verify_result(result);
    auto next = state;
    next["result"] = result;
    save(std::move(next));
    return result;
}

} // namespace pqkryvos

/**
 * Spustenie HTTPS uzla s explicitnymi certifikatmi a vlastnymi tajnymi klucmi.
 * @param argv - Artifacts, secret-dir, node-index, port, certificate, TLS key.
 * @return 0 po korektnom ukonceni, 1 pri chybe, 2 pri chybnych argumentoch.
 */
int main(int argc, char **argv) {
    using namespace pqkryvos;
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc != 7) {
            std::cerr << "usage: vote-node <artifacts> <secret-dir> "
                         "<node> <port> <certificate> <TLS-key>\n";
            return 2;
        }
        Node node(argv[1], argv[2], std::stoul(argv[3]));
        const int port = std::stoi(argv[4]);
        if (port < 1024 || port > 65535)
            throw std::runtime_error("port must be 1024..65535");
        httplib::SSLServer server(argv[5], argv[6]);
        if (!server.is_valid())
            throw std::runtime_error("invalid HTTPS certificate or TLS key");
        crypto::configure_post_quantum_tls(
            static_cast<ssl_ctx_st *>(server.tls_context()));
        server.set_payload_max_length(512 * 1024 * 1024);
        server.set_read_timeout(600, 0);
        server.set_write_timeout(600, 0);
        server.Get("/v2/board", [&](const auto &, auto &response) {
            std::lock_guard lock(node.mutex);
            try {
                response.set_content(board::snapshot(node).dump(),
                                     "application/json");
            } catch (const std::exception &error) {
                response.status = 409;
                response.set_content(Json({{"error", error.what()}}).dump(),
                                     "application/json");
            }
        });
        server.Get("/v2/result", [&](const auto &, auto &response) {
            std::lock_guard lock(node.mutex);
            if (node.index != 0 || !node.state.contains("result")) {
                response.status = 404;
                response.set_content("{\"error\":\"result unavailable\"}",
                                     "application/json");
            } else {
                response.set_content(node.state.at("result").dump(),
                                     "application/json");
            }
        });
        auto endpoint = [&](const char *path, auto action) {
            server.Post(path, [&, action](const auto &request, auto &response) {
                std::lock_guard lock(node.mutex);
                try {
                    response.set_content(
                        action(Json::parse(request.body)).dump(),
                        "application/json");
                } catch (const std::exception &error) {
                    response.status = 422;
                    response.set_content(Json({{"error", error.what()}}).dump(),
                                         "application/json");
                }
            });
        };
        endpoint("/v2/ballots", [&](const Json &data) {
            return board::cast(node, data);
        });
        endpoint("/v2/complaints", [&](const Json &data) {
            return board::complain(node, data);
        });
        endpoint("/v2/close", [&](const Json &request) {
            node.administrative(request, "close");
            return board::close(node);
        });
        endpoint("/v2/inspect", [&](const Json &request) {
            return node.inspect(node.administrative(request, "inspect"));
        });
        endpoint("/v2/seal", [&](const Json &request) {
            return board::seal(node, node.administrative(request, "seal"));
        });
        endpoint("/v2/aggregate", [&](const Json &request) {
            return node.aggregate(node.administrative(request, "aggregate"));
        });
        endpoint("/v2/prove-result", [&](const Json &request) {
            return node.result(node.administrative(request, "prove-result"));
        });
        std::cout << "PQKryvos trustee " << node.index
                  << " listening on HTTPS port " << port << '\n';
        if (!server.listen("127.0.0.1", port))
            throw std::runtime_error("HTTPS listener failed");
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "protocol node error: " << error.what() << '\n';
        return 1;
    }
}
