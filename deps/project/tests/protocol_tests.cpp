/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/tests/protocol_tests.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Realne dokazove vztahy, namietky a adversarialne testy PQKryvos.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: deps/project/docs/TESTING.md
 **********************************************************************/
#include "pqkryvos.h"
#include "vote_types.h"
#include <chrono>
#include <fstream>
#include <iostream>

namespace {
using namespace pqkryvos;
std::size_t checks = 0;

/** Pozitivna kontrola musi potvrdit skutocny ocakavany vysledok. */
void check(bool condition, const std::string &description) {
    if (!condition)
        throw std::runtime_error("check failed: " + description);
    ++checks;
    std::cout << "PASS " << description << '\n';
}

/**
 * Negativna kontrola zodpoveda konkretnemu dovodu odmietnutia.
 * Vynimka nesuvisiaca s testovanou vlastnostou sa nepovazuje za uspech.
 */
template <class Action>
void rejected(Action action,
              std::string_view reason,
              const std::string &description) {
    try {
        action();
    } catch (const std::exception &error) {
        check(std::string(error.what()).find(reason) != std::string::npos,
              description + " (expected rejection reason)");
        return;
    }
    throw std::runtime_error("invalid input accepted: " + description);
}

/**
 * Obnovenie privatneho agregatu pri teste, nie verejny vystup protokolu.
 * Kazde otvorenie musi najprv zodpovedat presnemu c_k v testovanom hlase.
 */
Opening reconstruct(Protocol &protocol,
                    const Path &artifacts,
                    const Json &ballot_record) {
    Opening total;
    const auto ballot = protocol.verify_ballot(ballot_record);
    for (std::size_t node = 0; node < 3; ++node) {
        auto secret =
            crypto::read_binary((artifacts / "private" /
                                 ("node_" + std::to_string(node)) / "kem.sk")
                                    .string());
        const auto clear = crypto::open_ml_kem768(
            secret,
            decode_envelope(ballot.at("parts").at(node).at("envelope")),
            ballot_aad(ballot, node));
        crypto::clear_secret(secret);
        const auto opening = decode_opening(Json::parse(clear), 1);
        check(
            bdlop::commit(
                protocol.commitment_key, opening.message, opening.randomness) ==
                decode_commitment(ballot.at("parts").at(node).at("commitment")),
            "encrypted opening matches trustee commitment");
        accumulate(total, opening);
    }
    return total;
}

/** Testovacia nastenka pouziva rovnaky format ako skutocny HTTPS server. */
Json board(Protocol &protocol,
           const Json &ballots,
           const Json &complaints = Json::array()) {
    return {{"election", protocol.setup.at("election")},
            {"setup_hash", protocol.setup_hash},
            {"phase", "checking"},
            {"ballots", ballots},
            {"complaints", complaints},
            {"acks", Json::array()}};
}

/**
 * Vytvorenie troch realnych ACK pre test uzavretia bez sietovej vrstvy.
 * Vsetky podpisy viazu presny hash celej sady hlasov a overenych namietok.
 */
Json seal(Protocol &protocol, const Path &artifacts, Json board) {
    const auto excluded = protocol.verify_board(board);
    const auto hash = board_digest(board);
    for (std::size_t node = 0; node < 3; ++node) {
        auto secret =
            crypto::read_binary((artifacts / "private" /
                                 ("node_" + std::to_string(node)) / "sign.sk")
                                    .string());
        board["acks"].push_back(sign_object(
            {{"election", protocol.setup.at("election")},
             {"setup_hash", protocol.setup_hash},
             {"node", node},
             {"board_hash", hash},
             {"accepted_count", board.at("ballots").size() - excluded.size()}},
            secret,
            "ack"));
        crypto::clear_secret(secret);
    }
    board["phase"] = "sealed";
    auto secret =
        crypto::read_binary((artifacts / "private/node_0/sign.sk").string());
    auto result = sign_object(board, secret, "board");
    crypto::clear_secret(secret);
    protocol.verify_sealed_board(result);
    return result;
}

/** Zaznam casu zahrna kompletnu operaciu vratane parsovania a integrity. */
template <class Action>
Json measured(std::ofstream &output, const std::string &name, Action action) {
    const auto start = std::chrono::steady_clock::now();
    auto result = action();
    const auto elapsed = std::chrono::duration<double, std::milli>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    output << name << ',' << elapsed << ',' << result.dump().size() << '\n';
    output.flush();
    std::cout << "MEASURE " << name << ": " << elapsed << " ms\n";
    return result;
}

/**
 * Priprava presneho otvarania pre negativne skusky obvodu hlasu.
 * Vypocet zavazku je spravny; zlyhat musi iba logika platnosti hlasu.
 */
Json invalid_vote_inputs(const Protocol &protocol,
                         const bdlop::Polynomial &message) {
    const bdlop::Randomness randomness{};
    const auto commitment =
        bdlop::commit(protocol.commitment_key, message, randomness);
    Json inputs = Json::object();
    for (std::size_t row = 0; row < 7; ++row)
        for (std::size_t i = 0; i < bdlop::degree; ++i)
            inputs["main.commitment[" + std::to_string(row) + "][" +
                   std::to_string(i) + "]"] =
                std::to_string(commitment[row][i]);
    for (std::size_t i = 0; i < bdlop::degree; ++i) {
        inputs["main.message[" + std::to_string(i) + "]"] =
            std::to_string(message[i]);
        for (std::size_t row = 0; row < 13; ++row)
            inputs["main.randomness[" + std::to_string(row) + "][" +
                   std::to_string(i) + "]"] = "0";
    }
    for (std::size_t i = 0; i < 4; ++i)
        inputs["main.ballot_id[" + std::to_string(i) + "]"] = "0";
    for (std::size_t limb = 0; limb < 4; ++limb)
        for (std::size_t bit = 0; bit < 32; ++bit)
            inputs["main.ballot_id_bits[" + std::to_string(limb) + "][" +
                   std::to_string(bit) + "]"] = "0";
    return inputs;
}
} // namespace

/**
 * Funkcna validacia uplnych vztahov s realnym Ligero, bez simulacie dokazov.
 * @param argv - Verejne artefakty a novy priecinok testovacich zaznamov.
 * @return 0 po vsetkych kontrolach, 1 pri chybe, 2 pri chybnom pouziti.
 */
int main(int argc, char **argv) {
    try {
        if (argc != 3) {
            std::cerr << "usage: protocol-tests <artifacts> <test-output>\n";
            return 2;
        }
        const Path artifacts = std::filesystem::absolute(argv[1]);
        const Path output = std::filesystem::absolute(argv[2]);
        std::filesystem::create_directories(output);
        Protocol protocol(artifacts);
        std::ofstream metrics(output / "measurements.csv");
        metrics << "operation,milliseconds,json_bytes\n";
        auto voter1 = crypto::read_binary(
            (artifacts / "private/voters/voter-001.sk").string());
        auto voter2 = crypto::read_binary(
            (artifacts / "private/voters/voter-002.sk").string());
        auto trustee1 = crypto::read_binary(
            (artifacts / "private/node_1/sign.sk").string());
        auto kem1 =
            crypto::read_binary((artifacts / "private/node_1/kem.sk").string());
        auto trustee0 = crypto::read_binary(
            (artifacts / "private/node_0/sign.sk").string());
        const auto first = measured(metrics, "ballot_prove", [&] {
            return protocol.make_ballot("voter-001", voter1, 1);
        });
        write_json(output / "ballot-001.json", first);
        auto bad_signature = first;
        auto signature_text = bad_signature.at("signature").get<std::string>();
        signature_text[0] = signature_text[0] == '0' ? '1' : '0';
        bad_signature["signature"] = signature_text;
        write_json(output / "ballot-bad-signature.json", bad_signature);
        rejected(
            [&] {
                protocol.verify_ballot(bad_signature);
            },
            "signature verification",
            "forged voter signature rejected");
        measured(metrics, "ballot_verify", [&] {
            return protocol.verify_ballot(first);
        });
        const auto total1 = reconstruct(protocol, artifacts, first);
        check(total1.message[0] == 0 && total1.message[1] == 1 &&
                  total1.message[2] == 0,
              "three shares reconstruct one-hot vote");
        check(first.at("payload").at("validity").at("public_inputs").size() ==
                  3407,
              "public proof exposes commitments and ID, not plaintext shares");
        bdlop::Polynomial invalid_vote{};
        rejected(
            [&] {
                protocol.prove("ballot",
                               invalid_vote_inputs(protocol, invalid_vote));
            },
            "unsatisfied",
            "empty ballot fails real R1CS");
        invalid_vote[0] = invalid_vote[1] = 1;
        rejected(
            [&] {
                protocol.prove("ballot",
                               invalid_vote_inputs(protocol, invalid_vote));
            },
            "unsatisfied",
            "two choices fail real R1CS");
        invalid_vote[1] = 0;
        invalid_vote[3] = 1;
        rejected(
            [&] {
                protocol.prove("ballot",
                               invalid_vote_inputs(protocol, invalid_vote));
            },
            "unsatisfied",
            "nonzero padding fails real R1CS");

        auto changed = first.at("payload");
        auto commitment = decode_commitment(changed["parts"][0]["commitment"]);
        commitment[0][0] = bdlop::add(commitment[0][0], 1);
        changed["parts"][0]["commitment"] = encode_commitment(commitment);
        write_json(output / "ballot-bad-commitment.json",
                   sign_object(changed, voter1, "ballot"));
        rejected(
            [&] {
                protocol.verify_ballot(sign_object(changed, voter1, "ballot"));
            },
            "proof public inputs",
            "changed aggregate commitment rejected");
        changed = first.at("payload");
        auto &altered_message =
            changed["validity"]["proof"]["prover_messages"][0][0];
        altered_message = altered_message == "0" ? "1" : "0";
        rejected(
            [&] {
                protocol.verify_ballot(sign_object(changed, voter1, "ballot"));
            },
            "native proof operation",
            "modified Ligero transcript rejected");
        changed = first.at("payload");
        changed["ballot_id"] = vote::random_id();
        rejected(
            [&] {
                protocol.verify_ballot(sign_object(changed, voter1, "ballot"));
            },
            "proof public inputs",
            "proof cannot move to another ballot ID");
        changed = first.at("payload");
        changed["voter"] = "unregistered";
        rejected(
            [&] {
                protocol.verify_ballot(sign_object(changed, voter1, "ballot"));
            },
            "not eligible",
            "unregistered voter rejected");
        rejected(
            [&] {
                protocol.verify_board(
                    board(protocol, Json::array({first, first})));
            },
            "duplicate voter",
            "duplicate voter rejected");

        const auto second = measured(metrics, "second_ballot_prove", [&] {
            return protocol.make_ballot("voter-002", voter2, 0);
        });
        const auto total2 = reconstruct(protocol, artifacts, second);
        auto reused = second.at("payload");
        reused["parts"][1]["envelope"] =
            first.at("payload").at("parts").at(1).at("envelope");
        const auto repeated = sign_object(reused, voter2, "ballot");
        write_json(output / "ballot-reused-ciphertext.json", repeated);
        protocol.verify_ballot(repeated);
        rejected(
            [&] {
                protocol.verify_board(
                    board(protocol, Json::array({first, repeated})));
            },
            "reused ciphertext",
            "ciphertext reuse rejected");

        // Platny dokaz hlasu sa nezmeni, ale jeden sifrovany podiel je iny.
        auto bad = second.at("payload");
        auto wrong_opening =
            decode_opening(Json::parse(crypto::open_ml_kem768(
                               kem1,
                               decode_envelope(bad["parts"][1]["envelope"]),
                               ballot_aad(bad, 1))),
                           1);
        wrong_opening.message[0] = bdlop::add(wrong_opening.message[0], 1);
        bad["parts"][1]["envelope"] = encode_envelope(
            crypto::seal_ml_kem768(protocol.node_key(1, "kem_pk"),
                                   encode_opening(wrong_opening).dump(),
                                   ballot_aad(bad, 1)));
        const auto invalid = sign_object(bad, voter2, "ballot");
        protocol.verify_ballot(invalid);
        write_json(output / "ballot-002-invalid.json", invalid);
        const auto complaint = measured(metrics, "complaint_prove", [&] {
            return protocol.make_complaint(invalid, 1, kem1, trustee1);
        });
        write_json(output / "complaint.json", complaint);
        measured(metrics, "complaint_verify", [&] {
            protocol.verify_complaint(complaint, invalid);
            return Json({{"verified", true}});
        });
        rejected(
            [&] {
                protocol.make_complaint(second, 1, kem1, trustee1);
            },
            "valid opening",
            "valid opening cannot be excluded by trustee assertion");
        rejected(
            [&] {
                protocol.verify_complaint(complaint, second);
            },
            "different ballot",
            "complaint cannot move to another ciphertext");
        auto false_message = complaint.at("payload");
        auto message =
            vote::unhex(false_message.at("message").get<std::string>());
        message[0] ^= 1;
        false_message["message"] = vote::hex(message);
        rejected(
            [&] {
                protocol.verify_complaint(
                    sign_object(false_message, trustee1, "complaint"), invalid);
            },
            "proof public inputs",
            "complaint cannot claim a different decryption message");

        const auto checked = board(
            protocol, Json::array({first, invalid}), Json::array({complaint}));
        check(protocol.verify_board(checked).size() == 1,
              "invalid opening excluded only after decryption proof");
        const auto sealed = seal(protocol, artifacts, checked);
        const auto result = measured(metrics, "result_prove", [&] {
            return protocol.make_result(sealed, total1, trustee0);
        });
        write_json(output / "result.json", result);
        Protocol independent(artifacts);
        const auto verified = measured(metrics, "complete_result_verify", [&] {
            return independent.verify_result(result);
        });
        check(verified.at("accepted_count") == 1 &&
                  verified.at("excluded_count") == 1 &&
                  verified.at("winners") == Json::array({0, 1, 0}),
              "public result selects expected winner after valid exclusion");
        const auto receipt =
            sign_object({{"election", protocol.setup.at("election")},
                         {"setup_hash", protocol.setup_hash},
                         {"ballot_id", first.at("payload").at("ballot_id")},
                         {"ballot_hash", digest(first.dump())},
                         {"position", 0}},
                        trustee0,
                        "receipt");
        check(protocol.verify_receipt(receipt, result).at("counted") == true,
              "registered receipt is included and counted in final board");
        changed = result.at("payload");
        changed["winners"] = Json::array({1, 0, 0});
        rejected(
            [&] {
                independent.verify_result(
                    sign_object(changed, trustee0, "result"));
            },
            "proof public inputs",
            "winner list bound to result proof");
        auto disagree = sealed.at("payload");
        auto node_ack = disagree["acks"][1]["payload"];
        node_ack["board_hash"] = digest("another ballot set");
        disagree["acks"][1] = sign_object(node_ack, trustee1, "ack");
        rejected(
            [&] {
                protocol.verify_sealed_board(
                    sign_object(disagree, trustee0, "board"));
            },
            "different ballots",
            "different trustee ballot sets cannot be sealed");

        Opening tie = total1;
        accumulate(tie, total2);
        const auto tie_result = measured(metrics, "tie_result_prove", [&] {
            return protocol.make_result(
                seal(protocol,
                     artifacts,
                     board(protocol, Json::array({first, second}))),
                tie,
                trustee0);
        });
        check(protocol.verify_result(tie_result).at("winners") ==
                  Json::array({1, 1, 0}),
              "result proof includes all tied winners");
        Opening empty;
        const auto empty_result = measured(metrics, "empty_result_prove", [&] {
            return protocol.make_result(
                seal(protocol, artifacts, board(protocol, Json::array())),
                empty,
                trustee0);
        });
        check(protocol.verify_result(empty_result).at("winners") ==
                  Json::array({0, 0, 0}),
              "empty election has no winner");
        rejected(
            [&] {
                protocol.verify_receipt(receipt, empty_result);
            },
            "receipt missing",
            "omission of registered ballot is detectable");

        // Predosle uspesne overenie nesmie obist kontrolu zmeneneho obvodu.
        const auto isolated = output / "changed-artifacts";
        std::filesystem::create_directories(isolated);
        for (const auto &[name, hash] : protocol.setup.at("files").items()) {
            (void)hash;
            if (name == "ballot.log" || name == "result.log")
                std::filesystem::copy_file(
                    artifacts / name,
                    isolated / name,
                    std::filesystem::copy_options::overwrite_existing);
            else if (!std::filesystem::exists(isolated / name))
                std::filesystem::create_symlink(artifacts / name,
                                                isolated / name);
        }
        const auto original_directory = protocol.directory;
        protocol.directory = isolated;
        protocol.verify_ballot(first);
        {
            std::ofstream changed_result_log(isolated / "result.log",
                                             std::ios::app);
            changed_result_log << '\n';
        }
        check(protocol.verify_ballot(first).at("voter") ==
                  first.at("payload").at("voter"),
              "unused circuit changes do not block ballot verification");
        {
            std::ofstream changed_log(isolated / "ballot.log", std::ios::app);
            changed_log << '\n';
        }
        rejected(
            [&] {
                protocol.verify_ballot(first);
            },
            "artifact changed",
            "cached ballot rejected after artifact change");
        protocol.directory = original_directory;
        const auto copied_verifier = output / "changed-verifier";
        std::filesystem::copy_file(
            protocol.proof_program,
            copied_verifier,
            std::filesystem::copy_options::overwrite_existing);
        const auto original_program = protocol.proof_program;
        protocol.proof_program = copied_verifier;
        protocol.verify_ballot(first);
        {
            std::ofstream changed_program(copied_verifier,
                                          std::ios::binary | std::ios::app);
            changed_program << '\0';
        }
        rejected(
            [&] {
                protocol.verify_ballot(first);
            },
            "verifier identity",
            "cached ballot rejected after verifier change");
        protocol.proof_program = original_program;
        crypto::clear_secret(voter1);
        crypto::clear_secret(voter2);
        crypto::clear_secret(trustee0);
        crypto::clear_secret(trustee1);
        crypto::clear_secret(kem1);
        std::cout << "Protocol checks passed: " << checks << '\n';
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "protocol test error: " << error.what() << '\n';
        return 1;
    }
}
