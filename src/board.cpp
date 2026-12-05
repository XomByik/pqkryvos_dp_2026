/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/board.cpp
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Implementacia registracie hlasov, namietok a uzavretia nastenky.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: docs/PQKRYVOS.md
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
    for (std::size_t position = 0; position < records.size(); ++position) {
        if (records[position].at("payload").at("voter") ==
            ballot.at("voter")) {
            if (records[position] != record)
                throw std::runtime_error(
                    "eligible voter already cast a ballot");
            return receipt(node, record, position);
        }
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
    for (const auto &prior : next.at("board").at("complaints")) {
        if (prior.at("payload").at("ballot_id") == target.at("ballot_id") &&
            prior.at("payload").at("node") == target.at("node")) {
            for (const auto &ballot : next.at("board").at("ballots")) {
                if (ballot.at("payload").at("ballot_id") ==
                    target.at("ballot_id"))
                    node.protocol.verify_complaint(complaint, ballot);
            }
            return {{"accepted", true}, {"retry", true}};
        }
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

} // namespace pqkryvos::board
