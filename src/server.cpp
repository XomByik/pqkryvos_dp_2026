/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/server.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: HTTPS autorita, spolocna nastenka a uzavretie PQKryvos.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 **********************************************************************/
#include "server.h"
#include "board.h"
#include "client.h"
#include "httplib.h"

#include <openssl/crypto.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <future>
#include <iostream>
#include <thread>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace pqkryvos {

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
          state_path(secrets / "protocol-state.json.zst"),
          meta_path(secrets / "protocol-meta.json"),
          ballots_path(secrets / "board-ballots.json"),
          result_path(secrets / "result.json") {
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
    if (std::filesystem::exists(meta_path)) {
        auto meta = read_json(meta_path, 64 * 1024 * 1024);
        if (meta.at("setup_hash") != protocol.setup_hash)
            throw std::runtime_error(
                "saved state belongs to another setup");
        state["setup_hash"] = meta.at("setup_hash");
        state["board"]["phase"] = meta.at("phase");
        state["board"]["complaints"] = meta.at("complaints");
        state["board"]["acks"] = meta.at("acks");
        if (meta.contains("inspection"))
            state["inspection"] = meta.at("inspection");
        if (meta.contains("sealed_hash"))
            state["sealed_hash"] = meta.at("sealed_hash");
        if (std::filesystem::exists(ballots_path))
            state["board"]["ballots"] =
                read_json(ballots_path, 1024 * 1024 * 1024);
        protocol.verify_board(state.at("board"));
        if (std::filesystem::exists(result_path)) {
            state["result"] = read_json(result_path, 512 * 1024 * 1024);
            protocol.verify_result(state.at("result"));
        }
    } else {
        const auto saved = std::filesystem::exists(state_path)
                               ? state_path
                               : secrets / "protocol-state.json";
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
    cached_board_hash = board_digest(state.at("board"));
}

Node::~Node() {
    crypto::clear_secret(sign_secret);
    crypto::clear_secret(kem_secret);
    OPENSSL_cleanse(&kem_relation, sizeof(kem_relation));
}

void Node::save_meta() {
    Json meta = {{"setup_hash", state.at("setup_hash")},
                 {"phase", state.at("board").at("phase")},
                 {"complaints", state.at("board").at("complaints")},
                 {"acks", state.at("board").at("acks")}};
    if (state.contains("inspection"))
        meta["inspection"] = state.at("inspection");
    if (state.contains("sealed_hash"))
        meta["sealed_hash"] = state.at("sealed_hash");
    write_json(meta_path, meta);
}

void Node::save(Json next) {
    state = std::move(next);
    save_meta();
}

void Node::save_ballots() {
    write_json(ballots_path, state.at("board").at("ballots"));
}

void Node::save_result(const Json &result) {
    write_json(result_path, result);
}

const Json &Node::administrative(const Json &request,
                                 std::string_view operation) {
    const auto &payload = verify_object(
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
    const auto &current = verify_object(
        signed_board, protocol.node_key(0, "sign_pk"), "board");
    if (current.at("phase") != "checking" || state.contains("sealed_hash"))
        throw std::runtime_error("inspection is unavailable in this phase");
    const auto excluded = protocol.verify_board(current);
    const auto hash = board_digest(current);
    if (index == 0 && hash != cached_board_hash)
        throw std::runtime_error("inspection snapshot is stale");
    const auto &records = current.at("ballots");
    const std::size_t n = records.size();
    struct ShareOutcome {
        bool skipped{true};
        bool valid{false};
        Opening opening{};
        Json complaint{};
    };
    std::vector<ShareOutcome> outcomes(n);
    auto inspect_one = [&](std::size_t i) {
        const auto &record = records[i];
        const auto &ballot = record.at("payload");
        if (excluded.contains(ballot.at("ballot_id").get<std::string>()))
            return;
        outcomes[i].skipped = false;
        try {
            const auto envelope = decode_envelope(
                ballot.at("parts").at(index).at("envelope"));
            const auto clear = crypto::open_ml_kem768(
                kem_secret, envelope, ballot_aad(ballot, index));
            auto opening = decode_opening(Json::parse(clear), 1);
            if (bdlop::commit(protocol.commitment_key,
                              opening.message,
                              opening.randomness) ==
                decode_commitment(
                    ballot.at("parts").at(index).at("commitment"))) {
                outcomes[i].valid = true;
                outcomes[i].opening = std::move(opening);
                return;
            }
        } catch (const std::exception &) {
        }
        outcomes[i].valid = false;
        outcomes[i].complaint = protocol.make_complaint(
            record, index, kem_secret, sign_secret);
    };
    const std::size_t workers =
        std::min<std::size_t>(n, std::max<std::size_t>(
                                     1, std::thread::hardware_concurrency()));
    if (workers <= 1) {
        for (std::size_t i = 0; i < n; ++i)
            inspect_one(i);
    } else {
        std::vector<std::thread> pool;
        pool.reserve(workers);
        for (std::size_t w = 0; w < workers; ++w) {
            pool.emplace_back([&, w]() {
                for (std::size_t i = w; i < n; i += workers)
                    inspect_one(i);
            });
        }
        for (auto &t : pool)
            t.join();
    }
    Opening aggregate;
    Json complaints = Json::array();
    for (std::size_t i = 0; i < n; ++i) {
        if (outcomes[i].skipped)
            continue;
        if (!outcomes[i].valid)
            complaints.push_back(std::move(outcomes[i].complaint));
        else
            accumulate(aggregate, outcomes[i].opening);
    }
    if (!complaints.empty())
        return {{"complaints", complaints}};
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
    state["inspection"] = {{"board_hash", hash},
                           {"opening", encode_opening(aggregate)},
                           {"ack", ack}};
    inspected_board_hash = hash;
    inspected_board = current;
    save_meta();
    return {{"complaints", complaints}, {"ack", ack}};
}

Json Node::aggregate(const Json &request_data) {
    Json reconstructed;
    const Json *signed_ptr = &request_data;
    if (!request_data.contains("payload") &&
        request_data.contains("board_hash") &&
        request_data.at("board_hash") == inspected_board_hash &&
        !inspected_board.is_null()) {
        inspected_board["phase"] = "sealed";
        inspected_board["acks"] = request_data.at("acks");
        reconstructed = {{"payload", std::move(inspected_board)},
                         {"signature", request_data.at("board_signature")}};
        signed_ptr = &reconstructed;
    }
    const auto [sealed, excluded, hash] =
        protocol.verify_sealed_board(*signed_ptr);
    (void)sealed;
    (void)excluded;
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
    state["sealed_hash"] = hash;
    save_meta();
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
    Json reconstructed_board;
    const Json *signed_ptr = nullptr;
    if (data.contains("board")) {
        signed_ptr = &data.at("board");
    } else if (data.contains("board_signature")) {
        reconstructed_board = {{"payload", state.at("board")},
                               {"signature", data.at("board_signature")}};
        signed_ptr = &reconstructed_board;
    } else {
        throw std::runtime_error("missing sealed board in result request");
    }
    const auto &signed_board = *signed_ptr;
    const auto [sealed, excluded, hash] =
        protocol.verify_sealed_board(signed_board);
    if (hash != cached_board_hash ||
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
    save_result(result);
    state["result"] = result;
    return result;
}

} // namespace pqkryvos

namespace pqkryvos::server {

void run_node_server(const Path &artifacts,
                     const Path &secrets,
                     std::size_t node_index,
                     int port,
                     const Path &cert_path,
                     const Path &key_path,
                     std::atomic<bool> *stop_flag,
                     std::atomic<bool> *ready_flag) {
    Node node(artifacts, secrets, node_index);
    if (port < 1024 || port > 65535)
        throw std::runtime_error("port must be 1024..65535");
    httplib::SSLServer server(cert_path.string().c_str(),
                              key_path.string().c_str());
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
    struct PreverifyDispatcher {
        std::mutex m;
        std::condition_variable cv;
        std::deque<Json> queue;
        std::size_t max_queue{64};
        bool stop{false};
        std::thread worker;

        void start(const std::vector<std::string> &urls,
                   const Path &ca,
                   std::size_t queue_limit) {
            max_queue = std::max<std::size_t>(1, queue_limit);
            worker = std::thread([this, urls, ca]() {
                while (true) {
                    Json item;
                    {
                        std::unique_lock<std::mutex> lock(m);
                        cv.wait(lock,
                                [&]() { return stop || !queue.empty(); });
                        if (stop)
                            return;
                        item = std::move(queue.front());
                        queue.pop_front();
                    }
                    std::vector<std::future<void>> futs;
                    futs.reserve(urls.size());
                    for (const auto &url : urls) {
                        futs.push_back(std::async(
                            std::launch::async, [&url, &ca, &item]() {
                                try {
                                    (void)client::request(
                                        url, ca, "/v2/preverify-ballot", item);
                                } catch (const std::exception &) {
                                }
                            }));
                    }
                    for (auto &f : futs)
                        f.get();
                }
            });
        }
        void push(Json item) {
            std::lock_guard<std::mutex> lock(m);
            if (stop || queue.size() >= max_queue)
                return;
            queue.push_back(std::move(item));
            cv.notify_one();
        }
        void shutdown() {
            if (!worker.joinable())
                return;
            {
                std::lock_guard<std::mutex> lock(m);
                stop = true;
            }
            cv.notify_all();
            worker.join();
        }
        ~PreverifyDispatcher() { shutdown(); }
    } preverify;
    const Path ca_path = cert_path.parent_path() / "ca.pem";
    if (node.index == 0 && std::filesystem::exists(ca_path) &&
        node.protocol.setup.contains("nodes") &&
        node.protocol.setup.at("nodes").size() >= 3) {
        std::vector<std::string> peer_urls;
        for (std::size_t peer = 1; peer < 3; ++peer)
            peer_urls.push_back(
                node.protocol.setup.at("nodes").at(peer).at("url").get<std::string>());
        preverify.start(peer_urls,
                        ca_path,
                        node.protocol.setup.at("voters").size());
    }

    auto endpoint = [&](const char *path, auto action) {
        server.Post(path, [&, action](const auto &request, auto &response) {
            std::lock_guard lock(node.mutex);
            try {
                response.set_content(action(Json::parse(request.body)).dump(),
                                     "application/json");
            } catch (const std::exception &error) {
                response.status = 422;
                response.set_content(Json({{"error", error.what()}}).dump(),
                                     "application/json");
            }
        });
    };
    if (node.index == 1 || node.index == 2) {
        server.Post("/v2/preverify-ballot",
                    [&](const auto &request, auto &response) {
                        try {
                            (void)node.protocol.verify_ballot(
                                Json::parse(request.body));
                            response.set_content("{\"ok\":true}",
                                                 "application/json");
                        } catch (const std::exception &error) {
                            response.status = 422;
                            response.set_content(
                                Json({{"error", error.what()}}).dump(),
                                "application/json");
                        }
                    });
    }
    endpoint("/v2/ballots", [&](const Json &data) {
        auto receipt = board::cast(node, data);
        if (node.index == 0 && preverify.worker.joinable())
            preverify.push(data);
        return receipt;
    });
    endpoint("/v2/complaints",
             [&](const Json &data) { return board::complain(node, data); });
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

    std::thread stopper;
    if (stop_flag) {
        stopper = std::thread([&]() {
            while (!stop_flag->load()) {
                if (ready_flag && server.is_running())
                    ready_flag->store(true);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            server.stop();
        });
    } else {
        std::cout << "Scitacia autorita PQKryvos " << node.index
                  << " pocuva na HTTPS porte " << port << '\n';
    }
    const bool ok = server.listen("127.0.0.1", port);
    preverify.shutdown();
    if (stopper.joinable())
        stopper.join();
    if (!ok && (!stop_flag || !stop_flag->load()))
        throw std::runtime_error("HTTPS listener failed");
}

int run_cli(int argc, char **argv) {
    try {
#ifndef _WIN32
        umask(077);
#endif
        if (argc != 7) {
            std::cerr << "pouzitie: pqkryvos --node <artefakty> <tajny-priecinok> "
                         "<uzol> <port> <certifikat> <TLS-kluc>\n";
            return 2;
        }
        run_node_server(argv[1],
                        argv[2],
                        std::stoul(argv[3]),
                        std::stoi(argv[4]),
                        argv[5],
                        argv[6]);
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "chyba uzla protokolu: " << error.what() << '\n';
        return 1;
    }
}

} // namespace pqkryvos::server
