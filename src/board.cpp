/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/board.cpp
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky
 *
 * Popis: Implementacia registracie hlasov, namietok a uzavretia nastenky.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 **********************************************************************/

#include "board.h"
#include "server.h"

#include <stdexcept>
#include <utility>

namespace pqkryvos::board {
namespace {

/**
 * Vytvori podpisane potvrdenie registracie hlasu na danej pozicii.
 * @param node - Autorita 0 podpisujuca potvrdenie.
 * @param record - Kanonicky zaznam prijateho hlasu.
 * @param position - Index hlasu v poli ballots.
 * @return Podpisany objekt typu receipt.
 */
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
        node.state["board"]["phase"] = "checking";
        node.save_meta();
    }
    return snapshot(node);
}

Json cast(Node &node, const Json &record) {
    if (node.index != 0)
        throw std::runtime_error("submit ballots to the bulletin board");
    const auto &ballot = node.protocol.verify_ballot(record);
    const auto &records = node.state.at("board").at("ballots");
    const auto new_id = ballot.at("ballot_id").get<std::string>();
    for (std::size_t position = 0; position < records.size(); ++position) {
        const auto &existing = records[position].at("payload");
        if (existing.at("voter") == ballot.at("voter")) {
            if (records[position] != record)
                throw std::runtime_error(
                    "eligible voter already cast a ballot");
            return receipt(node, record, position);
        }
        if (existing.at("ballot_id") == new_id)
            throw std::runtime_error("duplicate voter or ballot identifier");
        for (const auto &epart : existing.at("parts")) {
            const auto &ekem = epart.at("envelope").at("kem_ciphertext");
            for (const auto &npart : ballot.at("parts")) {
                if (npart.at("envelope").at("kem_ciphertext") == ekem ||
                    npart.at("envelope") == epart.at("envelope"))
                    throw std::runtime_error(
                        "reused ciphertext on bulletin board");
            }
        }
    }
    if (node.state.at("board").at("phase") != "voting")
        throw std::runtime_error("voting is closed");
    const auto position = records.size();
    node.state["board"]["ballots"].push_back(record);
    // Rezerva pre dokaz vysledku a duplikovany snapshot v lokalnom stave.
    if (node.state.at("board").dump().size() > 384 * 1024 * 1024) {
        node.state["board"]["ballots"].erase(
            node.state["board"]["ballots"].end() - 1);
        throw std::runtime_error(
            "bulletin board exceeds demo byte capacity");
    }
    node.cached_board_hash = board_digest(node.state.at("board"));
    node.save_meta();
    node.save_ballots();
    return receipt(node, record, position);
}

Json complain(Node &node, const Json &complaint) {
    if (node.index != 0 || node.state.at("board").at("phase") != "checking")
        throw std::runtime_error("board does not accept complaints now");
    const auto &target = complaint.at("payload");
    const auto &board = node.state.at("board");
    for (const auto &prior : board.at("complaints")) {
        if (prior.at("payload").at("ballot_id") == target.at("ballot_id") &&
            prior.at("payload").at("node") == target.at("node")) {
            for (const auto &ballot : board.at("ballots")) {
                if (ballot.at("payload").at("ballot_id") ==
                    target.at("ballot_id"))
                    node.protocol.verify_complaint(complaint, ballot);
            }
            return {{"accepted", true}, {"retry", true}};
        }
    }
    const Json *target_ballot = nullptr;
    for (const auto &ballot : board.at("ballots")) {
        if (ballot.at("payload").at("ballot_id") == target.at("ballot_id")) {
            target_ballot = &ballot;
            break;
        }
    }
    if (!target_ballot)
        throw std::runtime_error("unknown or duplicate complaint target");
    node.protocol.verify_complaint(complaint, *target_ballot);
    node.state["board"]["complaints"].push_back(complaint);
    node.cached_board_hash = board_digest(node.state.at("board"));
    node.save_meta();
    return {{"accepted", true}, {"retry", false}};
}

Json seal(Node &node, const Json &acks) {
    if (node.index != 0 || node.state.at("board").at("phase") != "checking")
        throw std::runtime_error("board cannot be sealed in this phase");
    if (!acks.is_array() || acks.size() != 3)
        throw std::runtime_error("bulletin board is not unanimously sealed");
    const auto excluded = node.protocol.verify_board(node.state.at("board"));
    const auto expected_count =
        node.state.at("board").at("ballots").size() - excluded.size();
    for (std::size_t idx = 0; idx < 3; ++idx) {
        const auto &ack = verify_object(
            acks.at(idx), node.protocol.node_key(idx, "sign_pk"), "ack");
        if (ack.at("election") != node.protocol.setup.at("election") ||
            ack.at("setup_hash") != node.protocol.setup_hash ||
            ack.at("node") != idx ||
            ack.at("board_hash") != node.cached_board_hash ||
            ack.at("accepted_count") != expected_count)
            throw std::runtime_error("trustees acknowledged different ballots");
    }
    node.state["board"]["phase"] = "sealed";
    node.state["board"]["acks"] = acks;
    node.save_meta();
    return {{"phase", "sealed"},
            {"acks", acks},
            {"signature", snapshot(node).at("signature")}};
}

} // namespace pqkryvos::board
