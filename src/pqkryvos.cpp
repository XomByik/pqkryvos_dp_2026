/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/pqkryvos.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Zavazky, kanonicke podpisy a prepojenie vsetkych dokazov.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 **********************************************************************/
#include "pqkryvos.h"
#include "mlkem_relation.h"
#include "runtime_bundle.h"
#include <openssl/evp.h>
#include <zstd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <condition_variable>
#include <exception>
#include <fstream>
#include <iostream>
#include <numeric>
#include <thread>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif
namespace pqkryvos {
namespace {
/** Overi podporovany rezim zverejnenia alebo skrytia poctov hlasov. */
bool is_public_tally(const Json &setup) {
    const auto mode = setup.value("tally_mode", std::string("hidden"));
    if (mode == "public")
        return true;
    if (mode == "hidden")
        return false;
    throw std::runtime_error("unsupported tally mode");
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
#ifndef _WIN32
        Path base = std::filesystem::is_directory("/dev/shm")
                        ? Path("/dev/shm")
                        : std::filesystem::temp_directory_path();
#else
        Path base = std::filesystem::temp_directory_path();
#endif
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            path = base / ("pqkryvos-proof-" + vote::random_id());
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
    const auto hw =
        std::max<std::size_t>(1, std::thread::hardware_concurrency());
    const bool is_verify_batch =
        arguments.size() >= 6 && arguments[1] == "verify-batch";
    std::size_t desired_threads = std::min<std::size_t>(4, hw);
    std::size_t min_threads = desired_threads;
    if (is_verify_batch) {
        const auto batch_count =
            std::max<std::size_t>(1, std::stoull(arguments[5]));
        desired_threads = std::min<std::size_t>(batch_count, hw);
        min_threads = std::min<std::size_t>(
            desired_threads, std::max<std::size_t>(1, hw / 4));
    }
    struct ThreadBudget {
        std::mutex m;
        std::condition_variable cv;
        std::size_t used{0};
    };
    static ThreadBudget budget;
    std::size_t granted_threads = min_threads;
    {
        std::unique_lock<std::mutex> lock(budget.m);
        budget.cv.wait(lock, [&]() {
            return budget.used == 0 || budget.used + min_threads <= hw;
        });
        const std::size_t avail = hw > budget.used ? hw - budget.used : 1;
        granted_threads = std::max<std::size_t>(
            1, std::min(desired_threads, avail));
        budget.used += granted_threads;
    }
    struct BudgetGuard {
        ThreadBudget &b;
        std::size_t n;
        ~BudgetGuard() {
            std::lock_guard<std::mutex> lock(b.m);
            b.used = b.used >= n ? b.used - n : 0;
            b.cv.notify_all();
        }
    } budget_guard{budget, granted_threads};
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
    std::vector<std::string> child_env_storage;
    std::vector<char *> child_env;
    bool has_omp_threads = false;
    bool has_omp_wait = false;
    for (char **e = environ; e && *e; ++e) {
        std::string_view entry(*e);
        if (entry.rfind("OMP_NUM_THREADS=", 0) == 0)
            has_omp_threads = true;
        else if (entry.rfind("OMP_WAIT_POLICY=", 0) == 0)
            has_omp_wait = true;
        child_env_storage.emplace_back(entry);
    }
    if (!has_omp_threads)
        child_env_storage.push_back("OMP_NUM_THREADS=" +
                                    std::to_string(granted_threads));
    if (!has_omp_wait)
        child_env_storage.push_back("OMP_WAIT_POLICY=PASSIVE");
    child_env.reserve(child_env_storage.size() + 1);
    for (auto &s : child_env_storage)
        child_env.push_back(s.data());
    child_env.push_back(nullptr);

    pid_t child;
    const int started = posix_spawn(
        &child, argv[0], &actions, nullptr, argv.data(), child_env.data());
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
    if (std::getenv("PQVOTE_PROFILE")) {
        std::ifstream lf(log);
        std::string line;
        while (std::getline(lf, line)) {
            if (line.find("[proof-profile]") != std::string::npos)
                std::cerr << line << "\n";
        }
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
std::vector<std::uint64_t> winners(const Opening &total,
                                   std::size_t count,
                                   std::size_t choices) {
    std::vector<std::uint64_t> out(choices, 0);
    const auto maximum = *std::max_element(
        total.message.begin(), total.message.begin() + choices);
    for (std::size_t i = 0; i < choices; ++i)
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

/** Rychly zapis docasneho JSON bez fsync() pre efemerne pracovne subory. */
void write_ephemeral_json(const Path &path, const Json &value) {
    check_numbers(value);
    const auto contents = value.dump();
#ifdef _WIN32
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out ||
        !out.write(contents.data(),
                   static_cast<std::streamsize>(contents.size())))
        throw std::runtime_error("ephemeral JSON write failed");
#else
    const int file = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (file < 0)
        throw std::runtime_error("cannot create ephemeral JSON output");
    std::size_t written = 0;
    bool ok = true;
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
    if (::close(file) != 0 || !ok)
        throw std::runtime_error("ephemeral JSON write failed");
#endif
}

void write_ephemeral_bytes(const Path &path,
                           const void *data,
                           std::size_t size) {
#ifdef _WIN32
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out ||
        (size > 0 && !out.write(static_cast<const char *>(data),
                                static_cast<std::streamsize>(size))))
        throw std::runtime_error("ephemeral binary write failed");
#else
    const int file = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (file < 0)
        throw std::runtime_error("cannot create ephemeral binary output");
    const auto *ptr = static_cast<const char *>(data);
    std::size_t written = 0;
    bool ok = true;
    while (written < size) {
        const auto count = ::write(file, ptr + written, size - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            ok = false;
            break;
        }
        written += static_cast<std::size_t>(count);
    }
    if (::close(file) != 0 || !ok)
        throw std::runtime_error("ephemeral binary write failed");
#endif
}

std::string base64_encode(const void *raw, std::size_t len) {
    static constexpr char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto *data = static_cast<const std::uint8_t *>(raw);
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (std::size_t i = 0; i < len; i += 3) {
        const std::uint32_t b0 = data[i];
        const std::uint32_t b1 = i + 1 < len ? data[i + 1] : 0;
        const std::uint32_t b2 = i + 2 < len ? data[i + 2] : 0;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(tbl[(triple >> 18) & 0x3F]);
        out.push_back(tbl[(triple >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? tbl[(triple >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? tbl[triple & 0x3F] : '=');
    }
    return out;
}

std::vector<std::uint8_t> base64_decode(std::string_view input) {
    if (input.size() % 4 != 0)
        throw std::runtime_error("invalid base64 length");
    static constexpr signed char inv[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
    std::vector<std::uint8_t> out;
    out.reserve((input.size() / 4) * 3);
    for (std::size_t i = 0; i < input.size(); i += 4) {
        const auto c0 = inv[static_cast<unsigned char>(input[i])];
        const auto c1 = inv[static_cast<unsigned char>(input[i + 1])];
        const bool p2 = input[i + 2] == '=';
        const bool p3 = input[i + 3] == '=';
        const auto c2 = p2 ? 0 : inv[static_cast<unsigned char>(input[i + 2])];
        const auto c3 = p3 ? 0 : inv[static_cast<unsigned char>(input[i + 3])];
        if (c0 < 0 || c1 < 0 || (!p2 && c2 < 0) || (!p3 && c3 < 0) ||
            (p2 && !p3))
            throw std::runtime_error("invalid base64 data");
        const std::uint32_t v =
            (static_cast<std::uint32_t>(c0) << 18) |
            (static_cast<std::uint32_t>(c1) << 12) |
            (static_cast<std::uint32_t>(c2) << 6) |
            static_cast<std::uint32_t>(c3);
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        if (!p2)
            out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        if (!p3)
            out.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }
    return out;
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

std::string signing_payload(const Json &value, std::string_view domain) {
    if (domain == "board") {
        Json header = {{"election", value.at("election")},
                       {"setup_hash", value.at("setup_hash")},
                       {"phase", value.at("phase")},
                       {"board_hash", board_digest(value)},
                       {"ballot_count", value.at("ballots").size()},
                       {"complaint_count", value.at("complaints").size()},
                       {"acks", value.at("acks")}};
        check_numbers(header);
        return "PQKRYVOS-2|board-header|" + header.dump();
    }
    if (domain == "result") {
        Json header = {
            {"election", value.at("election")},
            {"setup_hash", value.at("setup_hash")},
            {"tally_mode", value.at("tally_mode")},
            {"board_hash", value.at("board_hash")},
            {"board_signature", value.at("board").at("signature")},
            {"accepted_count", value.at("accepted_count")},
            {"winners", value.at("winners")},
            {"result_hash", digest(value.at("result").dump())}};
        if (value.contains("counts"))
            header["counts"] = value.at("counts");
        check_numbers(header);
        return "PQKRYVOS-2|result-header|" + header.dump();
    }
    check_numbers(value);
    return "PQKRYVOS-2|" + std::string(domain) + "|" + value.dump();
}

Json sign_object(const Json &value,
                 std::string_view secret_key,
                 std::string_view domain) {
    return {{"payload", value},
            {"signature",
             vote::hex(crypto::sign_ml_dsa65(
                 secret_key, signing_payload(value, domain)))}};
}

const Json &verify_object(const Json &record,
                          std::string_view public_key,
                          std::string_view domain) {
    if (!record.is_object() || record.size() != 2 ||
        !record.contains("payload") || !record.contains("signature"))
        throw std::runtime_error("invalid signed record schema");
    const auto &value = record.at("payload");
    if (!crypto::verify_ml_dsa65(public_key,
                                 signing_payload(value, domain),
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
    std::vector<std::uint8_t> buf;
    buf.reserve(bdlop::rows * bdlop::degree * 8);
    for (const auto &polynomial : value) {
        for (const auto coeff : polynomial) {
            for (int s = 0; s < 8; ++s)
                buf.push_back(
                    static_cast<std::uint8_t>((coeff >> (8 * s)) & 0xFF));
        }
    }
    return base64_encode(buf.data(), buf.size());
}

bdlop::Commitment decode_commitment(const Json &value) {
    if (value.is_string()) {
        const auto buf = base64_decode(value.get<std::string>());
        if (buf.size() != bdlop::rows * bdlop::degree * 8)
            throw std::runtime_error("invalid binary commitment size");
        bdlop::Commitment out{};
        std::size_t off = 0;
        for (std::size_t row = 0; row < bdlop::rows; ++row) {
            for (std::size_t i = 0; i < bdlop::degree; ++i) {
                std::uint64_t coeff = 0;
                for (int s = 0; s < 8; ++s)
                    coeff |= static_cast<std::uint64_t>(buf[off++]) << (8 * s);
                if (coeff >= bdlop::modulus)
                    throw std::runtime_error(
                        "commitment coefficient out of range");
                out[row][i] = coeff;
            }
        }
        return out;
    }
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
    (void)is_public_tally(setup);
    (void)choice_count();
    const char *program = std::getenv("PQVOTE_NATIVE_PROOF");
    if (program && *program) {
        proof_program = program;
    } else {
        proof_program = bundle::proof_program_path();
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
                             "dec_2"}) {
        if (!files.contains(std::string(name) + ".r1cs") &&
            !files.contains(std::string(name) + "_constraints.json"))
            throw std::runtime_error("incomplete protocol circuit manifest");
        for (const auto *suffix : {".log", ".sym"})
            if (!files.contains(std::string(name) + suffix))
                throw std::runtime_error(
                    "incomplete protocol circuit manifest");
    }
}

void Protocol::check_proof_program() const {
    const char *override_program = std::getenv("PQVOTE_NATIVE_PROOF");
    if (!override_program || !*override_program) {
        if (proof_program_checked)
            return;
    }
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
    proof_program_checked = true;
}

Protocol::~Protocol() {
#ifndef _WIN32
    for (auto &[name, entry] : sealed_circuits) {
        (void)name;
        if (entry.fd_constraints >= 0)
            ::close(entry.fd_constraints);
        if (entry.fd_log >= 0)
            ::close(entry.fd_log);
        if (entry.fd_sym >= 0)
            ::close(entry.fd_sym);
    }
#endif
}

Protocol::CircuitArtifacts
Protocol::ensure_circuit_artifacts(const std::string &circuit) const {
    std::lock_guard<std::mutex> lock(cache_mutex);
    if (const auto it = sealed_circuits.find(circuit);
        it != sealed_circuits.end())
        return it->second.paths;

    check_circuit_artifacts(circuit);
    SealedCircuit entry;
    const auto &files = setup.at("files");
    const std::string constraints_name =
        files.contains(circuit + ".r1cs") ? (circuit + ".r1cs")
                                          : (circuit + "_constraints.json");
#ifndef _WIN32
    auto seal_file = [](const Path &source, const char *label) -> int {
        const auto content = crypto::read_binary(source.string());
        const int fd = memfd_create(label, MFD_ALLOW_SEALING);
        if (fd < 0)
            return -1;
        std::size_t offset = 0;
        while (offset < content.size()) {
            const ssize_t wrote =
                ::write(fd, content.data() + offset, content.size() - offset);
            if (wrote <= 0) {
                if (wrote < 0 && errno == EINTR)
                    continue;
                ::close(fd);
                return -1;
            }
            offset += static_cast<std::size_t>(wrote);
        }
        if (::lseek(fd, 0, SEEK_SET) != 0) {
            ::close(fd);
            return -1;
        }
        (void)fcntl(fd,
                    F_ADD_SEALS,
                    F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
        return fd;
    };
    entry.fd_constraints =
        seal_file(directory / constraints_name, "pqvote-c");
    entry.fd_log = seal_file(directory / (circuit + ".log"), "pqvote-l");
    entry.fd_sym = seal_file(directory / (circuit + ".sym"), "pqvote-s");
    if (entry.fd_constraints >= 0 && entry.fd_log >= 0 && entry.fd_sym >= 0) {
        entry.paths.constraints =
            Path("/proc/self/fd/" + std::to_string(entry.fd_constraints));
        entry.paths.log =
            Path("/proc/self/fd/" + std::to_string(entry.fd_log));
        entry.paths.sym =
            Path("/proc/self/fd/" + std::to_string(entry.fd_sym));
    } else {
        if (entry.fd_constraints >= 0)
            ::close(entry.fd_constraints);
        if (entry.fd_log >= 0)
            ::close(entry.fd_log);
        if (entry.fd_sym >= 0)
            ::close(entry.fd_sym);
        entry.fd_constraints = entry.fd_log = entry.fd_sym = -1;
        entry.paths.constraints = directory / constraints_name;
        entry.paths.log = directory / (circuit + ".log");
        entry.paths.sym = directory / (circuit + ".sym");
    }
#else
    entry.paths.constraints = directory / constraints_name;
    entry.paths.log = directory / (circuit + ".log");
    entry.paths.sym = directory / (circuit + ".sym");
#endif
    const auto result = entry.paths;
    sealed_circuits.emplace(circuit, std::move(entry));
    return result;
}

Json Protocol::public_values_for(const std::string &circuit,
                                 const Json &expected) const {
    const auto build_from_order = [&](const std::vector<std::string> &order) {
        if (order.size() != expected.size())
            throw std::runtime_error("public circuit signals do not match schema");
        Json out = Json::array({"1"});
        for (const auto &name : order) {
            if (!expected.contains(name))
                throw std::runtime_error(
                    "public circuit signals do not match schema");
            const auto &val = expected.at(name);
            coefficient(val);
            out.push_back(val);
        }
        return out;
    };
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        if (const auto it = public_signal_cache.find(circuit);
            it != public_signal_cache.end())
            return build_from_order(it->second);
    }
    const auto sym_path = ensure_circuit_artifacts(circuit).sym;
    std::map<std::size_t, std::string> indices;
    std::ifstream input(sym_path);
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
    std::vector<std::string> order;
    order.reserve(indices.size());
    std::size_t expected_idx = 1;
    for (const auto &[index, name] : indices) {
        if (index != expected_idx++)
            throw std::runtime_error("noncontiguous public circuit signals");
        order.push_back(name);
    }
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        public_signal_cache.try_emplace(circuit, order);
    }
    return build_from_order(order);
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
    const auto &files = setup.at("files");
    const std::string constraints_name =
        files.contains(circuit + ".r1cs") ? (circuit + ".r1cs")
                                          : (circuit + "_constraints.json");
    check_named_artifact(constraints_name);
    check_named_artifact(circuit + ".log");
    check_named_artifact(circuit + ".sym");
}

std::string Protocol::node_key(std::size_t node,
                               const std::string &kind) const {
    if (node >= 3 || (kind != "sign_pk" && kind != "kem_pk"))
        throw std::runtime_error("invalid trustee key selector");
    return bytes(setup.at("nodes").at(node).at(kind),
                 kind == "sign_pk" ? 1952 : 1184);
}

Json Protocol::prove(const std::string &circuit, const Json &inputs) const {
    const auto artifacts = ensure_circuit_artifacts(circuit);
    if (!setup.at("files").contains(circuit + ".r1cs") &&
        !setup.at("files").contains(circuit + "_constraints.json"))
        throw std::runtime_error("circuit is not part of trusted setup");
    Temporary work;
    write_ephemeral_json(work.path / "inputs.json", inputs);
    run({proof_program.string(),
         "prove-native",
         artifacts.constraints.string(),
         artifacts.log.string(),
         artifacts.sym.string(),
         (work.path / "inputs.json").string(),
         (work.path / "proof.json").string(),
         (work.path / "public.json").string()},
        work.path / "proof.log");
    const char *override_program = std::getenv("PQVOTE_NATIVE_PROOF");
    if (override_program && *override_program)
        check_circuit_artifacts(circuit);
    return {{"proof", read_json(work.path / "proof.json")},
            {"public_inputs", read_json(work.path / "public.json")}};
}

void Protocol::verify(const std::string &circuit,
                      const Json &proof_record,
                      const Json &expected) {
    const auto public_input = public_values_for(circuit, expected);
    if (proof_record.contains("public_inputs") &&
        proof_record.at("public_inputs") != public_input)
        throw std::runtime_error(
            "proof public inputs do not match commitments");
    const auto identity =
        digest(setup_hash + "|" + circuit + "|" + public_input.dump() + "|" +
               proof_record.at("proof").dump());
    {
        std::unique_lock<std::mutex> lock(cache_mutex);
        if (verifying.contains(identity))
            cache_cv.wait(lock, [&]() { return !verifying.contains(identity); });
        if (verified.contains(identity))
            return;
        verifying.insert(identity);
    }
    struct VerifyingGuard {
        Protocol &p;
        const std::string &id;
        ~VerifyingGuard() {
            std::lock_guard<std::mutex> lock(p.cache_mutex);
            p.verifying.erase(id);
            p.cache_cv.notify_all();
        }
    } verifying_guard{*this, identity};
    const auto artifacts = ensure_circuit_artifacts(circuit);
    const char *override_program = std::getenv("PQVOTE_NATIVE_PROOF");
    if (override_program && *override_program)
        check_circuit_artifacts(circuit);
    Temporary work;
    write_ephemeral_json(work.path / "public.json", public_input);
    write_ephemeral_json(work.path / "proof.json", proof_record.at("proof"));
    run({proof_program.string(),
         "verify",
         artifacts.constraints.string(),
         artifacts.log.string(),
         (work.path / "public.json").string(),
         (work.path / "proof.json").string()},
        work.path / "verify.log");
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        verified.insert(identity);
    }
}

std::size_t Protocol::choice_count() const {
    std::size_t count = bdlop::default_choices;
    if (setup.contains("candidates") && setup.at("candidates").is_array())
        count = setup.at("candidates").size();
    else if (setup.contains("choice_count"))
        count = setup.at("choice_count").get<std::size_t>();
    if (count < bdlop::min_choices || count > bdlop::max_choices)
        throw std::runtime_error("unsupported candidate count in setup");
    if (setup.contains("choice_count") &&
        setup.at("choice_count").get<std::size_t>() != count)
        throw std::runtime_error("candidate count mismatches candidate list");
    return count;
}

Json Protocol::make_ballot(const std::string &voter,
                           std::string_view secret_key,
                           std::size_t choice) const {
    const auto choices = choice_count();
    if (choice >= choices)
        throw std::runtime_error("choice index out of range");
    if (!setup.at("voters").contains(voter))
        throw std::runtime_error("voter is not eligible in this setup");
    const auto key_message = "PQKRYVOS-2/local-key-check";
    if (!crypto::verify_ml_dsa65(
            bytes(setup.at("voters").at(voter), 1952),
            key_message,
            crypto::sign_ml_dsa65(secret_key, key_message)))
        throw std::runtime_error(
            "voter secret key does not match trusted setup");
    bdlop::Polynomial message{};
    message[choice] = 1;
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
    ballot["validity"] = {{"proof", prove("ballot", inputs).at("proof")}};
    return sign_object(ballot, secret_key, "ballot");
}

const Json &Protocol::verify_ballot(const Json &record) {
    const auto &claimed = record.at("payload");
    context(claimed, *this);
    const auto voter = claimed.at("voter").get<std::string>();
    if (!setup.at("voters").contains(voter))
        throw std::runtime_error("voter is not eligible");
    const auto &ballot = verify_object(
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
    const auto bhash = board_digest(board);
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        if (const auto it = verified_boards.find(bhash);
            it != verified_boards.end())
            return it->second;
    }
    const auto &records = board.at("ballots");
    const auto &complaint_records = board.at("complaints");
    if (!records.is_array() || !complaint_records.is_array() ||
        records.size() > setup.at("voters").size() ||
        complaint_records.size() > 3 * records.size())
        throw std::runtime_error("invalid bulletin board dimensions");

    struct PendingProof {
        std::string identity;
        Json public_input;
        const Json *proof;
    };
    const std::size_t n = records.size();
    std::vector<const Json *> verified_ballots(n, nullptr);
    std::vector<std::optional<PendingProof>> pending_per_ballot(n);

    auto prepare_one = [&](std::size_t i) {
        const auto &record = records[i];
        const auto &claimed = record.at("payload");
        context(claimed, *this);
        const auto voter = claimed.at("voter").get<std::string>();
        if (!setup.at("voters").contains(voter))
            throw std::runtime_error("voter is not eligible");
        const auto &ballot = verify_object(
            record, bytes(setup.at("voters").at(voter), 1952), "ballot");
        if (!ballot.at("parts").is_array() || ballot.at("parts").size() != 3)
            throw std::runtime_error("ballot must contain three trustee parts");
        bdlop::Commitment combined{};
        for (const auto &part : ballot.at("parts")) {
            bdlop::accumulate(combined,
                              decode_commitment(part.at("commitment")));
            decode_envelope(part.at("envelope"));
        }
        Json expected = commitment_signals(combined);
        ballot_signals(expected, ballot.at("ballot_id"));
        const auto &proof_record = ballot.at("validity");
        auto public_input = public_values_for("ballot", expected);
        if (proof_record.contains("public_inputs") &&
            proof_record.at("public_inputs") != public_input)
            throw std::runtime_error(
                "proof public inputs do not match commitments");
        const auto identity =
            digest(setup_hash + "|ballot|" + public_input.dump() + "|" +
                   proof_record.at("proof").dump());
        verified_ballots[i] = &ballot;
        bool already = false;
        {
            std::unique_lock<std::mutex> lock(cache_mutex);
            if (verifying.contains(identity))
                cache_cv.wait(
                    lock, [&]() { return !verifying.contains(identity); });
            already = verified.contains(identity);
        }
        if (!already)
            pending_per_ballot[i] = PendingProof{
                identity, std::move(public_input), &proof_record.at("proof")};
    };

    (void)ensure_circuit_artifacts("ballot");
    const std::size_t workers =
        std::min<std::size_t>(n, std::max<std::size_t>(
                                     1, std::thread::hardware_concurrency()));
    if (workers <= 1) {
        for (std::size_t i = 0; i < n; ++i)
            prepare_one(i);
    } else {
        std::vector<std::thread> pool;
        pool.reserve(workers);
        std::exception_ptr first_error;
        std::mutex err_mutex;
        for (std::size_t w = 0; w < workers; ++w) {
            pool.emplace_back([&, w]() {
                try {
                    for (std::size_t i = w; i < n; i += workers)
                        prepare_one(i);
                } catch (...) {
                    std::lock_guard<std::mutex> lk(err_mutex);
                    if (!first_error)
                        first_error = std::current_exception();
                }
            });
        }
        for (auto &t : pool)
            t.join();
        if (first_error)
            std::rethrow_exception(first_error);
    }

    std::vector<PendingProof> batch;
    std::set<std::string> seen_identities;
    for (std::size_t i = 0; i < n; ++i) {
        if (pending_per_ballot[i] &&
            seen_identities.insert(pending_per_ballot[i]->identity).second)
            batch.push_back(std::move(*pending_per_ballot[i]));
    }
    if (!batch.empty()) {
        const auto artifacts = ensure_circuit_artifacts("ballot");
        const char *override_program = std::getenv("PQVOTE_NATIVE_PROOF");
        if (override_program && *override_program)
            check_circuit_artifacts("ballot");
        Temporary work;
        for (std::size_t i = 0; i < batch.size(); ++i) {
            std::vector<std::uint64_t> pub_words;
            pub_words.reserve(batch[i].public_input.size() > 0
                                  ? batch[i].public_input.size() - 1
                                  : 0);
            for (std::size_t k = 1; k < batch[i].public_input.size(); ++k)
                pub_words.push_back(std::stoull(
                    batch[i].public_input[k].get<std::string>()));
            write_ephemeral_bytes(
                work.path / ("public_" + std::to_string(i) + ".bin"),
                pub_words.data(),
                pub_words.size() * sizeof(std::uint64_t));
            const auto &prf = *batch[i].proof;
            if (prf.is_object() &&
                prf.value("format", "") == "pqkryvos-ligero-transcript-v2") {
                const auto raw =
                    base64_decode(prf.at("blob").get<std::string>());
                write_ephemeral_bytes(
                    work.path / ("proof_" + std::to_string(i) + ".bin"),
                    raw.data(),
                    raw.size());
            } else {
                write_ephemeral_json(
                    work.path / ("proof_" + std::to_string(i) + ".json"),
                    prf);
            }
        }
        run({proof_program.string(),
             "verify-batch",
             artifacts.constraints.string(),
             artifacts.log.string(),
             work.path.string(),
             std::to_string(batch.size())},
            work.path / "verify_batch.log");
        {
            std::lock_guard<std::mutex> lock(cache_mutex);
            for (const auto &item : batch)
                verified.insert(item.identity);
        }
    }

    std::set<std::string> voter_ids, ballot_ids, ciphertexts, complaint_ids;
    std::map<std::string, const Json *> ballots;
    for (std::size_t i = 0; i < n; ++i) {
        const auto &record = records[i];
        const auto &ballot = *verified_ballots[i];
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
    for (const auto &complaint : complaint_records) {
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
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        verified_boards.try_emplace(bhash, excluded);
    }
    return excluded;
}

std::string board_digest(const Json &board) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        throw std::runtime_error("SHA-512 init failed");
    struct Guard {
        EVP_MD_CTX *c;
        ~Guard() { EVP_MD_CTX_free(c); }
    } guard{ctx};
    auto feed = [&](std::string_view sv) {
        if (EVP_DigestUpdate(ctx, sv.data(), sv.size()) != 1)
            throw std::runtime_error("SHA-512 update failed");
    };
    if (EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr) != 1)
        throw std::runtime_error("SHA-512 failed");
    feed("{\"ballots\":");
    feed(board.at("ballots").dump());
    feed(",\"complaints\":");
    feed(board.at("complaints").dump());
    feed(",\"election\":");
    feed(board.at("election").dump());
    feed(",\"setup_hash\":");
    feed(board.at("setup_hash").dump());
    feed("}");
    std::array<unsigned char, 64> out{};
    unsigned length = 0;
    if (EVP_DigestFinal_ex(ctx, out.data(), &length) != 1 ||
        length != out.size())
        throw std::runtime_error("SHA-512 failed");
    return vote::hex({reinterpret_cast<const char *>(out.data()), out.size()});
}

Protocol::SealedBoard Protocol::verify_sealed_board(const Json &signed_board) {
    const auto &board =
        verify_object(signed_board, node_key(0, "sign_pk"), "board");
    auto excluded = verify_board(board);
    if (board.at("phase") != "sealed" || board.at("acks").size() != 3)
        throw std::runtime_error("bulletin board is not unanimously sealed");
    const auto hash = board_digest(board);
    for (std::size_t node = 0; node < 3; ++node) {
        const auto &ack = verify_object(
            board.at("acks").at(node), node_key(node, "sign_pk"), "ack");
        context(ack, *this);
        if (ack.at("node") != node || ack.at("board_hash") != hash ||
            ack.at("accepted_count") !=
                board.at("ballots").size() - excluded.size())
            throw std::runtime_error("trustees acknowledged different ballots");
    }
    return {board, std::move(excluded), hash};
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
    const auto [board, excluded, bhash] = verify_sealed_board(signed_board);
    const auto count = board.at("ballots").size() - excluded.size();
    const auto commitment = aggregate_commitment(board, excluded);
    if (bdlop::commit(commitment_key, total.message, total.randomness) !=
        commitment)
        throw std::runtime_error("tally opening does not match bulletin board");
    Json inputs = commitment_signals(commitment);
    inputs["main.count"] = std::to_string(count);
    signals(inputs, "main.message", total.message);
    signals(inputs, "main.randomness", total.randomness);
    const auto choices = choice_count();
    const bool reveal_counts = is_public_tally(setup);
    const auto result = winners(total, count, choices);
    signals(inputs, "main.winners", result);
    Json output = {{"election", setup.at("election")},
                   {"setup_hash", setup_hash},
                   {"tally_mode", reveal_counts ? "public" : "hidden"},
                   {"board", signed_board},
                   {"board_hash", bhash},
                   {"accepted_count", count},
                   {"winners", result}};
    if (reveal_counts) {
        Json counts = Json::array();
        for (std::size_t i = 0; i < choices; ++i) {
            inputs["main.counts[" + std::to_string(i) + "]"] =
                std::to_string(total.message[i]);
            counts.push_back(total.message[i]);
        }
        output["counts"] = std::move(counts);
    }
    output["result"] = prove("result", inputs);
    return sign_object(output, signing_secret, "result");
}

Json Protocol::verify_result(const Json &record) {
    const auto &result =
        verify_object(record, node_key(0, "sign_pk"), "result");
    context(result, *this);
    const auto [board, excluded, bhash] =
        verify_sealed_board(result.at("board"));
    const auto count = board.at("ballots").size() - excluded.size();
    if (result.at("board_hash") != bhash ||
        result.at("accepted_count") != count)
        throw std::runtime_error("result does not match sealed ballot set");
    const auto choices = choice_count();
    const bool reveal_counts = is_public_tally(setup);
    const std::string expected_mode = reveal_counts ? "public" : "hidden";
    if (result.value("tally_mode", std::string("hidden")) != expected_mode)
        throw std::runtime_error("result tally mode mismatches setup");
    Json expected = commitment_signals(aggregate_commitment(board, excluded));
    expected["main.count"] = std::to_string(count);
    if (!result.at("winners").is_array() ||
        result.at("winners").size() != choices)
        throw std::runtime_error("invalid result format");
    for (std::size_t i = 0; i < choices; ++i) {
        const auto &value = result.at("winners").at(i);
        if (!value.is_number_unsigned() && !value.is_number_integer())
            throw std::runtime_error("invalid winner type");
        if (value != 0 && value != 1)
            throw std::runtime_error("invalid winner value");
        expected["main.winners[" + std::to_string(i) + "]"] =
            std::to_string(value.get<int>());
    }
    if (reveal_counts) {
        if (!result.contains("counts") || !result.at("counts").is_array() ||
            result.at("counts").size() != choices)
            throw std::runtime_error("missing public candidate counts");
        std::uint64_t sum = 0;
        for (std::size_t i = 0; i < choices; ++i) {
            const auto &entry = result.at("counts").at(i);
            if (!entry.is_number_unsigned())
                throw std::runtime_error("invalid public candidate count");
            const auto value = entry.get<std::uint64_t>();
            sum += value;
            expected["main.counts[" + std::to_string(i) + "]"] =
                std::to_string(value);
        }
        if (sum != count)
            throw std::runtime_error("public counts do not match total votes");
    } else if (result.contains("counts")) {
        throw std::runtime_error("unexpected public counts in hidden mode");
    }
    verify("result", result.at("result"), expected);
    Json verification = {{"verified", true},
                         {"tally_mode", expected_mode},
                         {"accepted_count", count},
                         {"excluded_count", excluded.size()},
                         {"winners", result.at("winners")},
                         {"board_hash", result.at("board_hash")}};
    if (reveal_counts)
        verification["counts"] = result.at("counts");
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
