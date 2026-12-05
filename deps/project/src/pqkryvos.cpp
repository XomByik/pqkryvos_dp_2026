/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/src/pqkryvos.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Zavazky, kanonicke podpisy a prepojenie vsetkych dokazov.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#include "pqkryvos.h"
#include "mlkem_relation.h"
#include "vote_types.h"
#include <openssl/evp.h>
#include <zstd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <numeric>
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
#include <unistd.h>
extern char **environ;
#endif
namespace pqkryvos {
namespace {
constexpr std::size_t parliament_parties = 5;
constexpr std::size_t candidates_per_party = 150;
constexpr std::size_t parliament_values = 755;
constexpr std::size_t packed_values = 151;
constexpr std::uint64_t ballot_vote_scale = 100000;
using ParliamentTally = std::array<std::uint64_t, parliament_values>;

/** Zakodovanie aditivnych 11-bitovych pocitadiel do polynomu spravy BDLOP. */
bdlop::Polynomial pack_parliament(const ParliamentTally &values) {
    bdlop::Polynomial packed{};
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (values[index] > 1000)
            throw std::runtime_error("parliament tally exceeds limit");
        packed[index / 5] += values[index] << (11 * (index % 5));
    }
    return packed;
}

/** Dekodovanie zabalenych pocitadiel a odmietnutie nepouzitych koeficientov. */
ParliamentTally unpack_parliament(const bdlop::Polynomial &packed) {
    ParliamentTally values{};
    for (std::size_t index = 0; index < values.size(); ++index)
        values[index] = (packed[index / 5] >> (11 * (index % 5))) & 2047;
    for (std::size_t index = packed_values; index < packed.size(); ++index)
        if (packed[index] != 0)
            throw std::runtime_error("parliament tally has extra data");
    return values;
}

/** Vypocet kvora, mandatov a poradia zvolenych kandidatov podla SR. */
Json parliament_results(const ParliamentTally &tally,
                        std::size_t count,
                        const Json &rules) {
    if (rules.value("type", std::string()) != "slovak-nr-demo" ||
        rules.value("seats", 0) != 150 ||
        rules.value("party_threshold_percent", 0) != 5 ||
        rules.value("preference_limit", 0) != 4 ||
        rules.value("preference_threshold_percent", 0) != 3 ||
        rules.value("candidate_count_per_party", 0) != 150 ||
        !rules.contains("parties") || rules["parties"].size() != 5)
        throw std::runtime_error("unsupported parliamentary election rules");

    std::uint64_t party_sum = 0;
    for (std::size_t party = 0; party < 5; ++party)
        party_sum += tally[party];
    if (party_sum != count)
        throw std::runtime_error("party totals do not match valid ballots");

    std::array<bool, 5> qualified{};
    std::array<std::uint64_t, 5> scaled{};
    std::array<std::uint64_t, 5> remainder{};
    std::uint64_t qualifying_votes = 0;
    for (std::size_t party = 0; party < 5; ++party) {
        qualified[party] = count != 0 && tally[party] * 100 >= count * 5;
        if (qualified[party]) {
            scaled[party] = tally[party] * ballot_vote_scale;
            qualifying_votes += scaled[party];
        }
    }

    std::array<std::uint64_t, 5> seats{};
    std::vector<std::size_t> ranked;
    for (std::size_t party = 0; party < 5; ++party)
        if (qualified[party])
            ranked.push_back(party);

    if (!ranked.empty()) {
        // Skalovanie testovacich hlasov, aby delitel 151 zostal nenulovy.
        const auto quota = (qualifying_votes + 75) / 151;
        if (quota == 0)
            throw std::runtime_error("parliamentary quota is zero");
        std::uint64_t assigned = 0;
        for (const auto party : ranked) {
            seats[party] = scaled[party] / quota;
            remainder[party] = scaled[party] % quota;
            assigned += seats[party];
        }
        auto lower_remainder = [&](std::size_t left, std::size_t right) {
            if (remainder[left] != remainder[right])
                return remainder[left] < remainder[right];
            if (tally[left] != tally[right])
                return tally[left] < tally[right];
            return left > right;
        };
        auto higher_remainder = [&](std::size_t left, std::size_t right) {
            if (remainder[left] != remainder[right])
                return remainder[left] > remainder[right];
            if (tally[left] != tally[right])
                return tally[left] > tally[right];
            return left < right;
        };
        while (assigned > 150) {
            const auto loser = *std::min_element(
                ranked.begin(), ranked.end(), lower_remainder);
            if (seats[loser] == 0)
                throw std::runtime_error("invalid parliamentary allocation");
            --seats[loser];
            --assigned;
        }
        std::sort(ranked.begin(), ranked.end(), higher_remainder);
        for (std::size_t index = 0; assigned < 150; ++index) {
            const auto party = ranked[index % ranked.size()];
            if (seats[party] < candidates_per_party) {
                ++seats[party];
                ++assigned;
            }
        }
    }

    Json party_votes = Json::array();
    Json preference_votes = Json::array();
    Json party_seats = Json::array();
    Json elected = Json::array();
    for (std::size_t party = 0; party < 5; ++party) {
        party_votes.push_back(tally[party]);
        Json candidates = Json::array();
        std::vector<std::size_t> preference_order;
        for (std::size_t candidate = 0; candidate < 150; ++candidate) {
            const auto votes = tally[5 + party * 150 + candidate];
            candidates.push_back(votes);
            if (qualified[party] && votes > 0 &&
                votes * 100 >= tally[party] * 3)
                preference_order.push_back(candidate);
        }
        preference_votes.push_back(std::move(candidates));
        std::sort(preference_order.begin(), preference_order.end(),
                  [&](std::size_t left, std::size_t right) {
                      const auto left_votes = tally[5 + party * 150 + left];
                      const auto right_votes = tally[5 + party * 150 + right];
                      return left_votes != right_votes
                                 ? left_votes > right_votes
                                 : left < right;
                  });
        Json elected_party = Json::array();
        for (const auto candidate : preference_order) {
            if (elected_party.size() >= seats[party])
                break;
            elected_party.push_back(candidate);
        }
        for (std::size_t candidate = 0;
             candidate < 150 && elected_party.size() < seats[party];
             ++candidate) {
            if (std::find(elected_party.begin(), elected_party.end(), candidate)
                == elected_party.end())
                elected_party.push_back(candidate);
        }
        elected.push_back(std::move(elected_party));
        party_seats.push_back(seats[party]);
    }
    return {{"party_votes", party_votes},
            {"preference_votes", preference_votes},
            {"seat_allocation", party_seats},
            {"elected_candidates", elected}};
}

/** Kanonicky decimalny zapis koeficientu, bez pretecenia a znamenka. */
std::uint64_t coefficient(const Json &value) {
    if (!value.is_string())
        throw std::runtime_error("field coefficient must be a decimal string");
    const auto text = value.get<std::string>();
    if (text.empty() || text.size() > 20 ||
        (text.size() > 1 && text[0] == '0') ||
        !std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return c >= '0' && c <= '9';
        }))
        throw std::runtime_error("noncanonical field coefficient");
    const auto result = std::stoull(text);
    if (result >= bdlop::modulus)
        throw std::runtime_error("field coefficient exceeds modulus");
    return result;
}

/** Prevod centrovanej celej hodnoty do Goldilocks bez zmeny vyznamu. */
std::string field_text(std::int64_t value) {
    return std::to_string(value < 0 ? bdlop::modulus - std::uint64_t(-value)
                                    : std::uint64_t(value));
}

/** Podpisovanie povoluje iba jednoznacne celoziselne JSON udaje. */
void check_numbers(const Json &value) {
    if (value.is_number_float() || value.is_binary() || value.is_discarded())
        throw std::runtime_error("noncanonical signed JSON value");
    if (value.is_structured())
        for (const auto &child : value)
            check_numbers(child);
}

/** Kanonicke male hex znaky a presna dlzka binarneho retazca. */
std::string bytes(const Json &value, std::size_t length) {
    if (!value.is_string())
        throw std::runtime_error("binary value must be hex text");
    const auto text = value.get<std::string>();
    if (text.size() != 2 * length ||
        !std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }))
        throw std::runtime_error("noncanonical hex value or length");
    return vote::unhex(text);
}

/** Sukromny pracovny adresar sa vymaze pri normalnom odchode aj vynimke. */
struct Temporary {
    Path path; // Vlastneny docasny adresar odstrani destruktor.
    Temporary() {
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            path = std::filesystem::temp_directory_path() /
                   ("pqkryvos-proof-" + vote::random_id());
            std::error_code error;
            if (std::filesystem::create_directory(path, error))
                return;
            if (error && error != std::errc::file_exists)
                break;
        }
        throw std::runtime_error("cannot allocate private proof directory");
    }
    ~Temporary() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

/**
 * Spustenie dokazoveho programu bez shellu a s oddelenym diagnostickym logom.
 * Proces: Spusti program bez shellu a presmeruje vystup do diagnostickeho logu.
 * @param arguments - Program a zoznam argumentov bez shell interpretacie.
 * @param log - Docasny subor pre stdout a stderr.
 * @return Kod programu; chybovy proces doplni diagnostiku do vynimky.
 */
void run(const std::vector<std::string> &arguments, const Path &log) {
#ifdef _WIN32
    const auto to_wide = [](const std::string &value) {
        const int size = MultiByteToWideChar(CP_UTF8,
                                             MB_ERR_INVALID_CHARS,
                                             value.data(),
                                             static_cast<int>(value.size()),
                                             nullptr,
                                             0);
        if (!size)
            throw std::runtime_error("invalid UTF-8 process argument");
        std::wstring output(static_cast<std::size_t>(size), L'\0');
        if (!MultiByteToWideChar(CP_UTF8,
                                 MB_ERR_INVALID_CHARS,
                                 value.data(),
                                 static_cast<int>(value.size()),
                                 output.data(),
                                 size))
            throw std::runtime_error("cannot encode process argument");
        return output;
    };
    const auto quote = [](const std::wstring &value) {
        std::wstring output(1, L'"');
        std::size_t slashes = 0;
        for (const wchar_t character : value) {
            if (character == L'\\') {
                ++slashes;
                continue;
            }
            if (character == L'"') {
                output.append(slashes * 2 + 1, L'\\');
                output += character;
            } else {
                output.append(slashes, L'\\');
                output += character;
            }
            slashes = 0;
        }
        output.append(slashes * 2, L'\\');
        output += L'"';
        return output;
    };

    if (arguments.empty())
        throw std::runtime_error("proof program path is empty");
    const auto executable = to_wide(arguments.front());
    std::wstring command = quote(executable);
    for (std::size_t i = 1; i < arguments.size(); ++i)
        command += L" " + quote(to_wide(arguments[i]));
    std::vector<wchar_t> command_line(command.begin(), command.end());
    command_line.push_back(L'\0');

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE output = CreateFileW(log.c_str(),
                                GENERIC_WRITE,
                                FILE_SHARE_READ,
                                &security,
                                CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL,
                                nullptr);
    if (output == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot create proof process log");

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = output;
    startup.hStdError = output;
    PROCESS_INFORMATION process{};
    const BOOL started = CreateProcessW(executable.c_str(),
                                        command_line.data(),
                                        nullptr,
                                        nullptr,
                                        TRUE,
                                        CREATE_NO_WINDOW,
                                        nullptr,
                                        nullptr,
                                        &startup,
                                        &process);
    CloseHandle(output);
    if (!started)
        throw std::runtime_error("cannot start native proof program");
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (exit_code != 0) {
        const auto detail = crypto::read_binary(log.string());
        throw std::runtime_error(
            "native proof operation failed (exit " +
            std::to_string(exit_code) + "): " +
            detail.substr(detail.size() > 4096 ? detail.size() - 4096 : 0));
    }
#else
    auto copied = arguments;
    std::vector<char *> argv;
    for (auto &argument : copied)
        argv.push_back(argument.data());
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions))
        throw std::runtime_error("cannot allocate proof process actions");
    if (posix_spawn_file_actions_addopen(
            &actions, 1, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600) ||
        posix_spawn_file_actions_adddup2(&actions, 1, 2)) {
        posix_spawn_file_actions_destroy(&actions);
        throw std::runtime_error("cannot redirect proof process output");
    }
    pid_t child;
    const int started =
        posix_spawn(&child, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    if (started)
        throw std::runtime_error("cannot start native proof program");
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            throw std::runtime_error("cannot wait for native proof program");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        const auto detail = crypto::read_binary(log.string());
        throw std::runtime_error(
            "native proof operation failed: " +
            detail.substr(detail.size() > 4096 ? detail.size() - 4096 : 0));
    }
#endif
}

/**
 * Pomenovanie a priradenie vektora v JSON pre pomocne vodice obvodu.
 */
template <class Values>
void signals(Json &output, const std::string &name, const Values &values) {
    for (std::size_t i = 0; i < values.size(); ++i) {
        const auto item = name + "[" + std::to_string(i) + "]";
        if constexpr (std::is_integral_v<typename Values::value_type>) {
            if constexpr (std::is_signed_v<typename Values::value_type>)
                output[item] = field_text(values[i]);
            else
                output[item] = std::to_string(values[i]);
        } else {
            signals(output, item, values[i]);
        }
    }
}

/** Verejne vodice, ktore otvaraju presne zadany zavazok. */
Json commitment_signals(const bdlop::Commitment &commitment) {
    Json out = Json::object();
    signals(out, "main.commitment", commitment);
    return out;
}

/** Pridanie styroch 32-bitovych casti 128-bitoveho identifikatora hlasu. */
void ballot_signals(Json &values, const Json &id) {
    const auto raw = bytes(id, 16);
    for (std::size_t limb = 0; limb < 4; ++limb) {
        std::uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i)
            value |=
                std::uint32_t(static_cast<unsigned char>(raw[4 * limb + i]))
                << (8 * i);
        values["main.ballot_id[" + std::to_string(limb) + "]"] =
            std::to_string(value);
    }
}

/** Sukromne vstupy bitoveho rozkladu verejneho 128-bitoveho ID. */
void ballot_witness_signals(Json &values, const Json &id) {
    const auto raw = bytes(id, 16);
    for (std::size_t limb = 0; limb < 4; ++limb) {
        std::uint32_t value = 0;
        for (unsigned i = 0; i < 4; ++i)
            value |=
                std::uint32_t(static_cast<unsigned char>(raw[4 * limb + i]))
                << (8 * i);
        for (unsigned bit = 0; bit < 32; ++bit)
            values["main.ballot_id_bits[" + std::to_string(limb) + "][" +
                   std::to_string(bit) + "]"] =
                std::to_string((value >> bit) & 1U);
    }
}

/** Verejne u, v a m musia byt odvodene z tej istej obalky ako namietka. */
Json decryption_signals(const crypto::Envelope &envelope,
                        std::string_view message) {
    const auto ciphertext = mlkem::cipher_relation(envelope.kem_ciphertext);
    Json out = Json::object();
    signals(out, "main.u", ciphertext.u);
    signals(out, "main.v", ciphertext.v);
    for (std::size_t i = 0; i < 256; ++i)
        out["main.message_bits[" + std::to_string(i) + "]"] = std::to_string(
            (static_cast<unsigned char>(message[i / 8]) >> (i % 8)) & 1);
    return out;
}

/**
 * Zoradenie ocakavanych verejnych hodnot podla realnych indexov v .sym.
 * @param expected - Kazdy verejny signal musi mat presny nazov a hodnotu.
 * @param symbols - Symboly z kompilacie toho isteho pripnuteho obvodu.
 * @return Vektor s konstantou 1 a vsetkymi verejnymi vstupmi/vystupmi.
 */
Json public_values(const Json &expected, const Path &symbols) {
    std::map<std::size_t, std::string> indices;
    std::ifstream input(symbols);
    std::string line;
    while (std::getline(input, line)) {
        const auto first = line.find(',');
        const auto second = line.find(',', first + 1);
        const auto third = line.find(',', second + 1);
        if (third == std::string::npos)
            throw std::runtime_error("invalid circuit symbol file");
        const auto name = line.substr(third + 1);
        if (expected.contains(name)) {
            const auto index =
                std::stoll(line.substr(first + 1, second - first - 1));
            if (index <= 0 || !indices.emplace(index, name).second)
                throw std::runtime_error(
                    "public circuit signal alias conflict");
        }
    }
    if (indices.size() != expected.size())
        throw std::runtime_error("public circuit signals do not match schema");
    Json out = Json::array({"1"});
    for (const auto &[index, name] : indices) {
        if (index != out.size())
            throw std::runtime_error("noncontiguous public circuit signals");
        coefficient(expected.at(name));
        out.push_back(expected.at(name));
    }
    return out;
}

/** Spolocny kontext kazdej spravy musi zodpovedat lokalnemu setupu. */
void context(const Json &payload, const Protocol &protocol) {
    if (payload.at("election") != protocol.setup.at("election") ||
        payload.at("setup_hash") != protocol.setup_hash)
        throw std::runtime_error("election or setup identity mismatch");
}

/**
 * Overenie spravnosti konkretneho otvarania; neplatny format je neplatny hlas.
 * @return true, ak je otvorenie kanonicke, ternarne a sedi jeho zavazok.
 */
bool valid_opening(const Protocol &protocol,
                   const Json &ballot,
                   std::size_t node,
                   const std::optional<std::string> &clear) {
    if (!clear)
        return false;
    try {
        const auto opening = decode_opening(Json::parse(*clear), 1);
        return bdlop::commit(protocol.commitment_key,
                             opening.message,
                             opening.randomness) ==
               decode_commitment(ballot.at("parts").at(node).at("commitment"));
    } catch (const std::exception &) {
        return false;
    }
}

/** Zoznam maximalnych moznosti; pri nulovom pocte hlasov su vsetky nula. */
std::array<std::uint64_t, 3> winners(const Opening &total, std::size_t count) {
    std::array<std::uint64_t, 3> out{};
    const auto maximum =
        *std::max_element(total.message.begin(), total.message.begin() + 3);
    for (std::size_t i = 0; i < 3; ++i)
        out[i] = count && total.message[i] == maximum ? 1 : 0;
    return out;
}
} // namespace

Json read_json(const Path &path, std::size_t limit) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input || input.tellg() < 0 ||
        static_cast<std::size_t>(input.tellg()) > limit)
        throw std::runtime_error("JSON file missing or exceeds byte limit");
    if (path.extension() == ".zst") {
        std::string frame(static_cast<std::size_t>(input.tellg()), '\0');
        input.seekg(0);
        if (!input.read(frame.data(), frame.size()))
            throw std::runtime_error("cannot read compressed JSON");
        const auto size = ZSTD_getFrameContentSize(frame.data(), frame.size());
        if (size == ZSTD_CONTENTSIZE_ERROR ||
            size == ZSTD_CONTENTSIZE_UNKNOWN || size > limit ||
            ZSTD_findFrameCompressedSize(frame.data(), frame.size()) !=
                frame.size())
            throw std::runtime_error("invalid compressed JSON frame or size");
        std::string contents(static_cast<std::size_t>(size), '\0');
        if (ZSTD_decompress(contents.data(), contents.size(),
                            frame.data(), frame.size()) != contents.size())
            throw std::runtime_error("cannot decompress JSON");
        return Json::parse(contents);
    }
    input.seekg(0);
    return Json::parse(input);
}

void write_json(const Path &path, const Json &value) {
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path());
    const Path temporary = path.string() + "." + vote::random_id() + ".tmp";
    auto contents = value.dump();
    if (path.extension() == ".zst") {
        std::string frame(ZSTD_compressBound(contents.size()), '\0');
        const auto size = ZSTD_compress(frame.data(), frame.size(),
                                        contents.data(), contents.size(), 1);
        if (ZSTD_isError(size))
            throw std::runtime_error("cannot compress JSON");
        frame.resize(size);
        contents = std::move(frame);
    }
#ifdef _WIN32
    const HANDLE file = CreateFileW(temporary.c_str(),
                                   GENERIC_WRITE,
                                   0,
                                   nullptr,
                                   CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL,
                                   nullptr);
    if (file == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot create atomic JSON output");
    bool ok = true;
    std::size_t written = 0;
    while (written < contents.size()) {
        const auto request = static_cast<DWORD>(std::min<std::size_t>(
            contents.size() - written, MAXDWORD));
        DWORD count = 0;
        if (!WriteFile(file,
                       contents.data() + written,
                       request,
                       &count,
                       nullptr) ||
            count == 0) {
            ok = false;
            break;
        }
        written += count;
    }
    if (!FlushFileBuffers(file))
        ok = false;
    if (!CloseHandle(file))
        ok = false;
    if (!ok || !MoveFileExW(temporary.c_str(),
                            path.c_str(),
                            MOVEFILE_REPLACE_EXISTING |
                                MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(temporary);
        throw std::runtime_error("atomic JSON write failed");
    }
#else
    const int file =
        ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (file < 0)
        throw std::runtime_error("cannot create atomic JSON output");
    bool ok = true;
    std::size_t written = 0;
    while (written < contents.size()) {
        const auto count =
            ::write(file, contents.data() + written, contents.size() - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            ok = false;
            break;
        }
        written += static_cast<std::size_t>(count);
    }
    const int synchronized = fsync(file);
    const int closed = ::close(file);
    if (synchronized || closed)
        ok = false;
    if (!ok || ::rename(temporary.c_str(), path.c_str())) {
        std::filesystem::remove(temporary);
        throw std::runtime_error("atomic JSON write failed");
    }
    // Samotny fsync suboru nestaci na trvalost nasledneho premenovania.
    const auto parent =
        path.parent_path().empty() ? Path(".") : path.parent_path();
    const int directory_file = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
    if (directory_file < 0)
        throw std::runtime_error("cannot synchronize JSON parent directory");
    const int directory_sync = fsync(directory_file);
    const int directory_close = ::close(directory_file);
    if (directory_sync || directory_close)
        throw std::runtime_error(
            "JSON parent directory synchronization failed");
#endif
}

std::string digest(std::string_view contents) {
    std::array<unsigned char, 64> out{};
    unsigned length = 0;
    if (EVP_Digest(contents.data(),
                   contents.size(),
                   out.data(),
                   &length,
                   EVP_sha512(),
                   nullptr) != 1 ||
        length != out.size())
        throw std::runtime_error("SHA-512 failed");
    return vote::hex({reinterpret_cast<const char *>(out.data()), out.size()});
}

Json sign_object(const Json &value,
                 std::string_view secret_key,
                 std::string_view domain) {
    check_numbers(value);
    return {{"payload", value},
            {"signature",
             vote::hex(crypto::sign_ml_dsa65(
                 secret_key,
                 "PQKRYVOS-2|" + std::string(domain) + "|" + value.dump()))}};
}

Json verify_object(const Json &record,
                   std::string_view public_key,
                   std::string_view domain) {
    if (!record.is_object() || record.size() != 2 ||
        !record.contains("payload") || !record.contains("signature"))
        throw std::runtime_error("invalid signed record schema");
    const auto &value = record.at("payload");
    check_numbers(value);
    if (!crypto::verify_ml_dsa65(public_key,
                                 "PQKRYVOS-2|" + std::string(domain) + "|" +
                                     value.dump(),
                                 bytes(record.at("signature"), 3309)))
        throw std::runtime_error("ML-DSA signature verification failed");
    return value;
}

Json encode_opening(const Opening &opening) {
    Json message = Json::array(), randomness = Json::array();
    for (const auto value : opening.message)
        message.push_back(std::to_string(value));
    for (const auto &polynomial : opening.randomness)
        randomness.push_back(polynomial);
    return {{"message", message}, {"randomness", randomness}};
}

Opening decode_opening(const Json &value, std::int64_t bound) {
    if (!value.is_object() || value.size() != 2 ||
        value.at("message").size() != bdlop::degree ||
        value.at("randomness").size() != bdlop::coins || bound < 1 ||
        bound > 3000)
        throw std::runtime_error("invalid commitment opening dimensions");
    Opening out;
    for (std::size_t i = 0; i < bdlop::degree; ++i)
        out.message[i] = coefficient(value.at("message").at(i));
    for (std::size_t j = 0; j < bdlop::coins; ++j) {
        const auto &row = value.at("randomness").at(j);
        if (!row.is_array() || row.size() != bdlop::degree)
            throw std::runtime_error("invalid opening randomness dimensions");
        for (std::size_t i = 0; i < bdlop::degree; ++i) {
            if (!row[i].is_number_integer())
                throw std::runtime_error("opening randomness exceeds bound");
            // JSON porovnanie uint64 s int64 moze z UINT64_MAX spravit -1.
            // Rozsah kladneho typu overime pred konverziou znamienka.
            if (row[i].is_number_unsigned() &&
                row[i].get<std::uint64_t>() > std::uint64_t(bound))
                throw std::runtime_error("opening randomness exceeds bound");
            const auto integer = row[i].get<std::int64_t>();
            if (integer < -bound || integer > bound)
                throw std::runtime_error("opening randomness exceeds bound");
            out.randomness[j][i] = integer;
        }
    }
    return out;
}

Json encode_commitment(const bdlop::Commitment &value) {
    Json out = Json::array();
    for (const auto &polynomial : value) {
        Json row = Json::array();
        for (const auto coefficient : polynomial)
            row.push_back(std::to_string(coefficient));
        out.push_back(std::move(row));
    }
    return out;
}

bdlop::Commitment decode_commitment(const Json &value) {
    if (!value.is_array() || value.size() != bdlop::rows)
        throw std::runtime_error("invalid commitment rows");
    bdlop::Commitment out{};
    for (std::size_t row = 0; row < bdlop::rows; ++row) {
        if (!value[row].is_array() || value[row].size() != bdlop::degree)
            throw std::runtime_error("invalid commitment coefficients");
        for (std::size_t i = 0; i < bdlop::degree; ++i)
            out[row][i] = coefficient(value[row][i]);
    }
    return out;
}

Json encode_envelope(const crypto::Envelope &value) {
    return {{"kem_ciphertext", vote::hex(value.kem_ciphertext)},
            {"nonce", vote::hex(value.nonce)},
            {"ciphertext", vote::hex(value.ciphertext)},
            {"tag", vote::hex(value.tag)}};
}

crypto::Envelope decode_envelope(const Json &value) {
    if (!value.is_object() || value.size() != 4 ||
        !value.at("ciphertext").is_string() ||
        value.at("ciphertext").get<std::string>().size() > 2 * 1024 * 1024)
        throw std::runtime_error("invalid encrypted opening schema");
    return {bytes(value.at("kem_ciphertext"), 1088),
            bytes(value.at("nonce"), 12),
            bytes(value.at("ciphertext"),
                  value.at("ciphertext").get<std::string>().size() / 2),
            bytes(value.at("tag"), 16)};
}

std::string ballot_aad(const Json &ballot, std::size_t node) {
    return Json({"PQKRYVOS-2/opening",
                 ballot.at("election"),
                 ballot.at("setup_hash"),
                 ballot.at("voter"),
                 ballot.at("ballot_id"),
                 node,
                 digest(ballot.at("parts").at(node).at("commitment").dump())})
        .dump();
}

Protocol::Protocol(const Path &artifacts)
    : directory(std::filesystem::absolute(artifacts)) {
    const auto manifest = read_json(directory / "setup.json");
    setup =
        verify_object(manifest,
                      bytes(manifest.at("payload").at("authority_pk"), 1952),
                      "setup");
    setup_hash = digest(manifest.dump());
    if (setup.at("version") != "PQKRYVOS-2" || setup.at("nodes").size() != 3 ||
        !setup.at("voters").is_object() || setup.at("voters").empty() ||
        setup.at("voters").size() > 1000)
        throw std::runtime_error("unsupported or invalid protocol setup");
    const char *program = std::getenv("PQVOTE_NATIVE_PROOF");
    if (program) {
        proof_program = program;
    } else {
#ifdef _WIN32
        std::wstring executable(32768, L'\0');
        const DWORD length = GetModuleFileNameW(
            nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (length == 0 || length >= executable.size())
            throw std::runtime_error("cannot find executable directory");
        executable.resize(length);
        proof_program = Path(executable).parent_path() / "pqvote-proof.exe";
        if (!std::filesystem::exists(proof_program))
            proof_program = Path(PQVOTE_BUILD_DIR) /
                            "native-proof-host/main/pqvote-proof.exe";
#else
        proof_program = Path(PQVOTE_BUILD_DIR) /
                        "native-proof-host/main/pqvote-proof";
#endif
    }
    check_proof_program();
    check_named_artifact("bdlop.json");
    const auto parameters = read_json(directory / "bdlop.json").at("key");
    if (!parameters.is_array() || parameters.size() != 7)
        throw std::runtime_error("invalid BDLOP key rows");
    for (std::size_t row = 0; row < 7; ++row) {
        if (!parameters[row].is_array() || parameters[row].size() != 7)
            throw std::runtime_error("invalid BDLOP key columns");
        for (std::size_t column = 0; column < 7; ++column) {
            if (!parameters[row][column].is_array() ||
                parameters[row][column].size() != bdlop::degree)
                throw std::runtime_error("invalid BDLOP key degree");
            for (std::size_t i = 0; i < bdlop::degree; ++i)
                commitment_key[row][column][i] =
                    coefficient(parameters[row][column][i]);
        }
    }
}

void Protocol::check_artifacts() const {
    const auto &files = setup.at("files");
    if (!files.is_object() || !files.contains("bdlop.json"))
        throw std::runtime_error("missing protocol artifact manifest");
    check_proof_program();
    for (const auto &[name, hash] : files.items()) {
        (void)hash;
        check_named_artifact(name);
    }
    for (const auto *name : {"ballot", "result", "dec_0", "dec_1",
                             "dec_2"})
        for (const auto *suffix : {"_constraints.json", ".log", ".sym"})
            if (!files.contains(std::string(name) + suffix))
                throw std::runtime_error(
                    "incomplete protocol circuit manifest");
}

void Protocol::check_proof_program() const {
    const auto program_hash =
        digest(crypto::read_binary(proof_program.string()));
    bool approved = program_hash ==
                    setup.at("proof_program_hash").get<std::string>();
    if (setup.contains("proof_program_hashes")) {
        const auto &hashes = setup.at("proof_program_hashes");
        if (!hashes.is_array() || hashes.empty() || hashes.size() > 8)
            throw std::runtime_error("invalid native verifier identities");
        approved = false;
        for (const auto &hash : hashes) {
            if (!hash.is_string())
                throw std::runtime_error("invalid native verifier identity");
            approved |= hash.get<std::string>() == program_hash;
        }
    }
    if (!approved)
        throw std::runtime_error("native verifier identity changed");
}

void Protocol::check_named_artifact(const std::string &name) const {
    const auto &files = setup.at("files");
    if (!files.is_object() || !files.contains(name) ||
        name.find('/') != std::string::npos ||
        name.find('\\') != std::string::npos ||
        name.find("..") != std::string::npos ||
        digest(crypto::read_binary((directory / name).string())) !=
            files.at(name).get<std::string>())
        throw std::runtime_error("protocol artifact changed: " + name);
}

/** Overi iba subory jedneho dokazu; cely setup bol overeny pri nacitani. */
void Protocol::check_circuit_artifacts(const std::string &circuit) const {
    static const std::set<std::string> allowed{
        "ballot", "result", "dec_0", "dec_1", "dec_2"};
    if (!allowed.contains(circuit))
        throw std::runtime_error("unknown protocol circuit");
    check_proof_program();
    for (const auto *suffix : {"_constraints.json", ".log", ".sym"}) {
        const auto name = circuit + suffix;
        check_named_artifact(name);
    }
}

std::string Protocol::node_key(std::size_t node,
                               const std::string &kind) const {
    if (node >= 3 || (kind != "sign_pk" && kind != "kem_pk"))
        throw std::runtime_error("invalid trustee key selector");
    return bytes(setup.at("nodes").at(node).at(kind),
                 kind == "sign_pk" ? 1952 : 1184);
}

Json Protocol::prove(const std::string &circuit, const Json &inputs) const {
    check_circuit_artifacts(circuit);
    if (!setup.at("files").contains(circuit + "_constraints.json"))
        throw std::runtime_error("circuit is not part of trusted setup");
    Temporary work;
    write_json(work.path / "inputs.json", inputs);
    run({proof_program.string(),
         "prove-native",
         (directory / (circuit + "_constraints.json")).string(),
         (directory / (circuit + ".log")).string(),
         (directory / (circuit + ".sym")).string(),
         (work.path / "inputs.json").string(),
         (work.path / "proof.json").string(),
         (work.path / "public.json").string()},
        work.path / "proof.log");
    check_circuit_artifacts(circuit);
    return {{"proof", read_json(work.path / "proof.json")},
            {"public_inputs", read_json(work.path / "public.json")}};
}

void Protocol::verify(const std::string &circuit,
                      const Json &proof_record,
                      const Json &expected) {
    check_circuit_artifacts(circuit);
    const auto public_input =
        public_values(expected, directory / (circuit + ".sym"));
    if (proof_record.at("public_inputs") != public_input)
        throw std::runtime_error(
            "proof public inputs do not match commitments");
    const auto identity =
        digest(setup_hash + "|" + circuit + "|" + proof_record.dump());
    if (verified.contains(identity))
        return;
    Temporary work;
    write_json(work.path / "public.json", public_input);
    write_json(work.path / "proof.json", proof_record.at("proof"));
    run({proof_program.string(),
         "verify",
         (directory / (circuit + "_constraints.json")).string(),
         (directory / (circuit + ".log")).string(),
         (work.path / "public.json").string(),
         (work.path / "proof.json").string()},
        work.path / "verify.log");
    check_circuit_artifacts(circuit);
    verified.insert(identity);
}

Json Protocol::make_ballot(const std::string &voter,
                           std::string_view secret_key,
                           std::size_t choice) const {
    if (choice >= bdlop::choices)
        throw std::runtime_error("choice must be 0, 1, or 2");
    bdlop::Polynomial message{};
    message[choice] = 1;
    return make_ballot_message(voter, secret_key, message, {});
}

Json Protocol::make_parliament_ballot(
    const std::string &voter,
    std::string_view secret_key,
    std::size_t party,
    const std::vector<std::size_t> &preferences) const {
    if (!setup.contains("election_rules"))
        throw std::runtime_error("setup is not a parliamentary election");
    if (party >= parliament_parties || preferences.size() > 4)
        throw std::runtime_error("party or preference count is invalid");

    ParliamentTally selections{};
    selections[party] = 1;
    std::vector<std::size_t> selected{party};
    std::set<std::size_t> unique;
    for (const auto candidate : preferences) {
        if (candidate >= candidates_per_party ||
            !unique.insert(candidate).second)
            throw std::runtime_error("candidate preference is invalid");
        const auto index =
            5 + party * candidates_per_party + candidate;
        selections[index] = 1;
        selected.push_back(index);
    }
    return make_ballot_message(
        voter, secret_key, pack_parliament(selections), selected);
}

Json Protocol::make_ballot_message(const std::string &voter,
                                   std::string_view secret_key,
                                   const bdlop::Polynomial &message,
                                   const std::vector<std::size_t> &selection)
    const {
    if (!setup.at("voters").contains(voter))
        throw std::runtime_error("voter is not eligible in this setup");
    const auto key_message = "PQKRYVOS-2/local-key-check";
    if (!crypto::verify_ml_dsa65(
            bytes(setup.at("voters").at(voter), 1952),
            key_message,
            crypto::sign_ml_dsa65(secret_key, key_message)))
        throw std::runtime_error(
            "voter secret key does not match trusted setup");
    const auto shares = bdlop::split_message(message);
    std::array<Opening, 3> openings;
    Opening total;
    bdlop::Commitment combined{};
    Json ballot = {{"election", setup.at("election")},
                   {"setup_hash", setup_hash},
                   {"voter", voter},
                   {"ballot_id", vote::random_id()},
                   {"parts", Json::array()}};
    for (std::size_t node = 0; node < 3; ++node) {
        openings[node] = {shares[node], bdlop::generate_randomness()};
        const auto commitment = bdlop::commit(
            commitment_key, shares[node], openings[node].randomness);
        bdlop::accumulate(combined, commitment);
        accumulate(total, openings[node]);
        ballot["parts"].push_back(
            {{"commitment", encode_commitment(commitment)}});
    }
    // AAD uz obsahuje vsetky zavazky; obalky nevstupuju do svojej vlastnej AAD.
    for (std::size_t node = 0; node < 3; ++node)
        ballot["parts"][node]["envelope"] = encode_envelope(
            crypto::seal_ml_kem768(node_key(node, "kem_pk"),
                                   encode_opening(openings[node]).dump(),
                                   ballot_aad(ballot, node)));
    Json inputs = commitment_signals(combined);
    ballot_signals(inputs, ballot.at("ballot_id"));
    ballot_witness_signals(inputs, ballot.at("ballot_id"));
    signals(inputs, "main.message", total.message);
    signals(inputs, "main.randomness", total.randomness);
    if (setup.contains("election_rules")) {
        std::array<unsigned, parliament_values> bits{};
        for (const auto index : selection) {
            if (index >= bits.size() || bits[index] != 0)
                throw std::runtime_error("invalid parliamentary selection");
            bits[index] = 1;
        }
        if (selection.empty())
            throw std::runtime_error("parliamentary selection is missing");
        signals(inputs, "main.selection", bits);
    } else if (!selection.empty()) {
        throw std::runtime_error("unexpected parliamentary selection");
    }
    ballot["validity"] = prove("ballot", inputs);
    return sign_object(ballot, secret_key, "ballot");
}

Json Protocol::verify_ballot(const Json &record) {
    const auto &claimed = record.at("payload");
    context(claimed, *this);
    const auto voter = claimed.at("voter").get<std::string>();
    if (!setup.at("voters").contains(voter))
        throw std::runtime_error("voter is not eligible");
    const auto ballot = verify_object(
        record, bytes(setup.at("voters").at(voter), 1952), "ballot");
    if (!ballot.at("parts").is_array() || ballot.at("parts").size() != 3)
        throw std::runtime_error("ballot must contain three trustee parts");
    bdlop::Commitment combined{};
    for (const auto &part : ballot.at("parts")) {
        bdlop::accumulate(combined, decode_commitment(part.at("commitment")));
        decode_envelope(part.at("envelope"));
    }
    Json expected = commitment_signals(combined);
    ballot_signals(expected, ballot.at("ballot_id"));
    verify("ballot", ballot.at("validity"), expected);
    return ballot;
}

Json Protocol::make_complaint(const Json &ballot_record,
                              std::size_t node,
                              std::string_view kem_secret,
                              std::string_view signing_secret) const {
    if (node >= 3)
        throw std::runtime_error("invalid complaint trustee");
    const auto &ballot = ballot_record.at("payload");
    const auto envelope =
        decode_envelope(ballot.at("parts").at(node).at("envelope"));
    const auto public_relation =
        mlkem::public_relation(node_key(node, "kem_pk"));
    const auto secret = mlkem::secret_relation(public_relation, kem_secret);
    const auto decoded = mlkem::decrypt_relation(
        secret, mlkem::cipher_relation(envelope.kem_ciphertext));
    const auto clear = crypto::open_disclosed_mlkem768(node_key(node, "kem_pk"),
                                                       envelope,
                                                       ballot_aad(ballot, node),
                                                       decoded.message);
    if (valid_opening(*this, ballot, node, clear))
        throw std::runtime_error("cannot complain about a valid opening");
    Json inputs = decryption_signals(envelope, decoded.message);
    signals(inputs, "main.secret", secret.secret);
    signals(inputs, "main.error", secret.error);
    signals(inputs, "main.key_quotient", secret.key_quotient);
    signals(inputs, "main.dec_quotient", decoded.quotient);
    signals(inputs, "main.residue", decoded.residue);
    return sign_object(
        {{"election", setup.at("election")},
         {"setup_hash", setup_hash},
         {"node", node},
         {"ballot_id", ballot.at("ballot_id")},
         {"ballot_hash", digest(ballot_record.dump())},
         {"message", vote::hex(decoded.message)},
         {"decryption", prove("dec_" + std::to_string(node), inputs)}},
        signing_secret,
        "complaint");
}

void Protocol::verify_complaint(const Json &record, const Json &ballot_record) {
    const auto node = record.at("payload").at("node").get<std::size_t>();
    const auto complaint =
        verify_object(record, node_key(node, "sign_pk"), "complaint");
    context(complaint, *this);
    const auto &ballot = ballot_record.at("payload");
    if (complaint.at("ballot_hash") != digest(ballot_record.dump()) ||
        complaint.at("ballot_id") != ballot.at("ballot_id"))
        throw std::runtime_error("complaint targets a different ballot");
    const auto message = bytes(complaint.at("message"), 32);
    const auto envelope =
        decode_envelope(ballot.at("parts").at(node).at("envelope"));
    verify("dec_" + std::to_string(node),
           complaint.at("decryption"),
           decryption_signals(envelope, message));
    const auto clear = crypto::open_disclosed_mlkem768(
        node_key(node, "kem_pk"), envelope, ballot_aad(ballot, node), message);
    if (valid_opening(*this, ballot, node, clear))
        throw std::runtime_error("complaint does not prove an invalid opening");
}

std::set<std::string> Protocol::verify_board(const Json &board) {
    context(board, *this);
    if (!board.at("ballots").is_array() || !board.at("complaints").is_array() ||
        board.at("ballots").size() > setup.at("voters").size() ||
        board.at("complaints").size() > 3 * board.at("ballots").size())
        throw std::runtime_error("invalid bulletin board dimensions");
    std::set<std::string> voter_ids, ballot_ids, ciphertexts, complaint_ids;
    std::map<std::string, const Json *> ballots;
    for (const auto &record : board.at("ballots")) {
        const auto ballot = verify_ballot(record);
        const auto id = ballot.at("ballot_id").get<std::string>();
        if (!voter_ids.insert(ballot.at("voter").get<std::string>()).second ||
            !ballot_ids.insert(id).second)
            throw std::runtime_error("duplicate voter or ballot identifier");
        for (const auto &part : ballot.at("parts"))
            if (!ciphertexts.insert(digest(part.at("envelope").dump()))
                     .second ||
                !ciphertexts
                     .insert("kem:" + part.at("envelope")
                                          .at("kem_ciphertext")
                                          .get<std::string>())
                     .second)
                throw std::runtime_error("reused ciphertext on bulletin board");
        ballots.emplace(id, &record);
    }
    std::set<std::string> excluded;
    for (const auto &complaint : board.at("complaints")) {
        const auto &payload = complaint.at("payload");
        const auto id = payload.at("ballot_id").get<std::string>();
        const auto target = ballots.find(id);
        if (target == ballots.end() ||
            !complaint_ids
                 .insert(id + "|" +
                         std::to_string(payload.at("node").get<int>()))
                 .second)
            throw std::runtime_error("unknown or duplicate complaint target");
        verify_complaint(complaint, *target->second);
        excluded.insert(id);
    }
    return excluded;
}

std::string board_digest(const Json &board) {
    return digest(Json({{"election", board.at("election")},
                        {"setup_hash", board.at("setup_hash")},
                        {"ballots", board.at("ballots")},
                        {"complaints", board.at("complaints")}})
                      .dump());
}

Json Protocol::verify_sealed_board(const Json &signed_board) {
    const auto board =
        verify_object(signed_board, node_key(0, "sign_pk"), "board");
    const auto excluded = verify_board(board);
    if (board.at("phase") != "sealed" || board.at("acks").size() != 3)
        throw std::runtime_error("bulletin board is not unanimously sealed");
    const auto hash = board_digest(board);
    for (std::size_t node = 0; node < 3; ++node) {
        const auto ack = verify_object(
            board.at("acks").at(node), node_key(node, "sign_pk"), "ack");
        context(ack, *this);
        if (ack.at("node") != node || ack.at("board_hash") != hash ||
            ack.at("accepted_count") !=
                board.at("ballots").size() - excluded.size())
            throw std::runtime_error("trustees acknowledged different ballots");
    }
    return board;
}

bdlop::Commitment aggregate_commitment(const Json &board,
                                       const std::set<std::string> &excluded,
                                       int node) {
    bdlop::Commitment combined{};
    for (const auto &record : board.at("ballots")) {
        const auto &ballot = record.at("payload");
        if (excluded.contains(ballot.at("ballot_id").get<std::string>()))
            continue;
        for (int index = 0; index < 3; ++index)
            if (node < 0 || node == index)
                bdlop::accumulate(
                    combined,
                    decode_commitment(
                        ballot.at("parts").at(index).at("commitment")));
    }
    return combined;
}

void accumulate(Opening &target, const Opening &value) {
    for (std::size_t i = 0; i < bdlop::degree; ++i) {
        target.message[i] = bdlop::add(target.message[i], value.message[i]);
        for (std::size_t j = 0; j < bdlop::coins; ++j)
            target.randomness[j][i] += value.randomness[j][i];
    }
}

Json Protocol::make_result(const Json &signed_board,
                           const Opening &total,
                           std::string_view signing_secret) {
    const auto board = verify_sealed_board(signed_board);
    const auto excluded = verify_board(board);
    const auto count = board.at("ballots").size() - excluded.size();
    const auto commitment = aggregate_commitment(board, excluded);
    if (bdlop::commit(commitment_key, total.message, total.randomness) !=
        commitment)
        throw std::runtime_error("tally opening does not match bulletin board");
    Json inputs = commitment_signals(commitment);
    inputs["main.count"] = std::to_string(count);
    signals(inputs, "main.message", total.message);
    signals(inputs, "main.randomness", total.randomness);
    Json output = {{"election", setup.at("election")},
                   {"setup_hash", setup_hash},
                   {"board", signed_board},
                   {"board_hash", board_digest(board)},
                   {"accepted_count", count}};
    if (setup.contains("election_rules")) {
        const auto tally = unpack_parliament(total.message);
        const auto summary = parliament_results(
            tally, count, setup.at("election_rules"));
        for (std::size_t index = 0; index < packed_values; ++index)
            inputs["main.tally[" + std::to_string(index) + "]"] =
                std::to_string(total.message[index]);
        output.update(summary);
    } else {
        const auto result = winners(total, count);
        signals(inputs, "main.winners", result);
        output["winners"] = result;
    }
    output["result"] = prove("result", inputs);
    return sign_object(output, signing_secret, "result");
}

Json Protocol::verify_result(const Json &record) {
    const auto result = verify_object(record, node_key(0, "sign_pk"), "result");
    context(result, *this);
    const auto board = verify_sealed_board(result.at("board"));
    const auto excluded = verify_board(board);
    const auto count = board.at("ballots").size() - excluded.size();
    if (result.at("board_hash") != board_digest(board) ||
        result.at("accepted_count") != count)
        throw std::runtime_error("result does not match sealed ballot set");
    Json expected = commitment_signals(aggregate_commitment(board, excluded));
    expected["main.count"] = std::to_string(count);
    Json summary;
    if (setup.contains("election_rules")) {
        const auto &party_votes = result.at("party_votes");
        const auto &preference_votes = result.at("preference_votes");
        if (!party_votes.is_array() || party_votes.size() != 5 ||
            !preference_votes.is_array() || preference_votes.size() != 5)
            throw std::runtime_error("invalid parliamentary tally format");
        ParliamentTally tally{};
        for (std::size_t party = 0; party < 5; ++party) {
            if (!party_votes[party].is_number_unsigned() ||
                !preference_votes[party].is_array() ||
                preference_votes[party].size() != 150)
                throw std::runtime_error("invalid party or candidate tally");
            tally[party] = party_votes[party].get<std::uint64_t>();
            for (std::size_t candidate = 0; candidate < 150; ++candidate) {
                const auto &value = preference_votes[party][candidate];
                if (!value.is_number_unsigned())
                    throw std::runtime_error("invalid preference tally value");
                tally[5 + party * 150 + candidate] =
                    value.get<std::uint64_t>();
            }
        }
        summary = parliament_results(
            tally, count, setup.at("election_rules"));
        if (result.at("party_votes") != summary.at("party_votes") ||
            result.at("preference_votes") !=
                summary.at("preference_votes") ||
            result.at("seat_allocation") != summary.at("seat_allocation") ||
            result.at("elected_candidates") !=
                summary.at("elected_candidates"))
            throw std::runtime_error("parliamentary result is inconsistent");
        const auto packed = pack_parliament(tally);
        for (std::size_t index = 0; index < packed_values; ++index)
            expected["main.tally[" + std::to_string(index) + "]"] =
                std::to_string(packed[index]);
    } else {
        if (!result.at("winners").is_array() ||
            result.at("winners").size() != 3)
            throw std::runtime_error("invalid result format");
        for (std::size_t i = 0; i < 3; ++i) {
            const auto &value = result.at("winners").at(i);
            if (!value.is_number_unsigned() && !value.is_number_integer())
                throw std::runtime_error("invalid winner type");
            if (value != 0 && value != 1)
                throw std::runtime_error("invalid winner value");
            expected["main.winners[" + std::to_string(i) + "]"] =
                std::to_string(value.get<int>());
        }
    }
    verify("result", result.at("result"), expected);
    Json verification = {{"verified", true},
                         {"accepted_count", count},
                         {"excluded_count", excluded.size()},
                         {"board_hash", result.at("board_hash")}};
    if (setup.contains("election_rules"))
        verification.update(summary);
    else
        verification["winners"] = result.at("winners");
    return verification;
}
Json Protocol::verify_receipt(const Json &receipt, const Json &result) {
    verify_result(result);
    const auto accepted =
        verify_object(receipt, node_key(0, "sign_pk"), "receipt");
    context(accepted, *this);
    const auto &board = result.at("payload").at("board").at("payload");
    const auto position = accepted.at("position").get<std::size_t>();
    if (position >= board.at("ballots").size())
        throw std::runtime_error("registered receipt missing from final board");
    const auto &ballot = board.at("ballots").at(position);
    if (accepted.at("ballot_hash") != digest(ballot.dump()) ||
        accepted.at("ballot_id") != ballot.at("payload").at("ballot_id"))
        throw std::runtime_error("registered receipt was replaced or moved");
    const auto excluded = verify_board(board);
    return {{"included", true},
            {"counted",
             !excluded.contains(
                 ballot.at("payload").at("ballot_id").get<std::string>())}};
}
} // namespace pqkryvos
