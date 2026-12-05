/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/runtime_bundle.cpp
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Dekompresia vnorenych nastrojov (pqvote-proof, circom) a
 * obvodov Circom priamo do operacnej pamate bez instalacie na disk.
 * Vyuzite zdroje:
 * - Linux memfd_create: https://man7.org/linux/man-pages/man2/memfd_create.2
 * - zstd: https://github.com/facebook/zstd
 * Podrobnosti: docs/USAGE.md
 **********************************************************************/

#include "runtime_bundle.h"

#include <zstd.h>

#include <cstring>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace pqkryvos::bundle {
namespace {

#ifndef _WIN32
/**
 * Vyhlada vnoreny zaznam podla presneho relativneho nazvu.
 * @param name - Hladany nazov v poli kEmbeddedAssets.
 * @return Ukazovatel na zaznam alebo vynimka, ak zaznam chyba.
 */
const EmbeddedAsset &find_asset(std::string_view name) {
    for (std::size_t i = 0; i < kEmbeddedAssetCount; ++i) {
        if (name == kEmbeddedAssets[i].name)
            return kEmbeddedAssets[i];
    }
    throw std::runtime_error("missing embedded runtime asset: " +
                             std::string(name));
}
#endif

/**
 * Dekomprimuje vnoreny zaznam zstd do vlastneho retazca bajtov v RAM.
 * @param asset - Zaznam z tabulky vnorenych zdrojov.
 * @return Rozbaleny obsah s overenou dlzkou.
 */
std::string decompress_asset(const EmbeddedAsset &asset) {
    std::string out(asset.uncompressed_size, '\0');
    const std::size_t written = ZSTD_decompress(
        out.data(), out.size(), asset.data, asset.compressed_size);
    if (ZSTD_isError(written) || written != asset.uncompressed_size)
        throw std::runtime_error("cannot decompress embedded asset: " +
                                 std::string(asset.name));
    return out;
}

#ifndef _WIN32
/**
 * Rozbali binarny nastroj do anonymneho pamatoveho suboru (memfd).
 *
 * Proces:
 * 1. Vytvori memfd s povolenym pecatenim (bez MFD_CLOEXEC pre exec).
 * 2. Zapise vsetky rozbalene bajty a vrati kurzor na zaciatok.
 * 3. Zapeceati memfd proti dalsim zmenam a vrati /proc/self/fd/<fd>.
 *
 * @param asset_name - Nazov vnorenej binarky v tabulke.
 * @param label - Popisny nazov memfd pre diagnostiku jadra.
 * @return Cesta /proc/self/fd/<fd> platna do ukoncenia procesu.
 */
std::filesystem::path materialize_memfd(std::string_view asset_name,
                                        const char *label) {
    const auto bytes = decompress_asset(find_asset(asset_name));
    const int fd = memfd_create(label, MFD_ALLOW_SEALING);
    if (fd < 0)
        throw std::runtime_error("memfd_create failed for embedded binary");
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const ssize_t wrote =
            write(fd, bytes.data() + offset, bytes.size() - offset);
        if (wrote <= 0) {
            close(fd);
            throw std::runtime_error("write to memfd failed");
        }
        offset += static_cast<std::size_t>(wrote);
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        throw std::runtime_error("lseek on memfd failed");
    }
    // Zabrani uprave binarnej pamate pocas behu procesu.
    (void)fcntl(fd,
                F_ADD_SEALS,
                F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
    return std::filesystem::path("/proc/self/fd/" + std::to_string(fd));
}
#endif

#ifdef _WIN32
/**
 * Rozbali vsetky vnorene binarky a DLL do docasneho priecinka %TEMP%.
 * Pri ukonceni procesu sa priecinok automaticky zmaze.
 */
const std::filesystem::path &windows_bin_dir() {
    struct BinHolder {
        std::filesystem::path dir;
        BinHolder() {
            const auto pid = static_cast<unsigned long>(GetCurrentProcessId());
            dir = std::filesystem::temp_directory_path() /
                  ("pqkryvos-rt-" + std::to_string(pid));
            std::filesystem::create_directories(dir);
            for (std::size_t i = 0; i < kEmbeddedAssetCount; ++i) {
                const std::string_view name = kEmbeddedAssets[i].name;
                if (name.rfind("bin/", 0) != 0)
                    continue;
                const auto file = dir / std::filesystem::path(name.substr(4));
                const auto content = decompress_asset(kEmbeddedAssets[i]);
                std::ofstream out(file, std::ios::binary | std::ios::trunc);
                if (!out ||
                    !out.write(content.data(),
                               static_cast<std::streamsize>(content.size())))
                    throw std::runtime_error("cannot unpack runtime binary: " +
                                             file.string());
            }
        }
        ~BinHolder() {
            std::error_code ignored;
            std::filesystem::remove_all(dir, ignored);
        }
    };
    static BinHolder holder;
    return holder.dir;
}
#endif

/**
 * Vytvori bezpecny docasny priecinok v /dev/shm (Linux) alebo %TEMP% (Windows).
 * @return Cesta k novemu prazdnemu priecinku.
 */
std::filesystem::path create_ram_directory() {
#ifndef _WIN32
    std::string pattern = "/dev/shm/pqkryvos-circuits-XXXXXX";
    if (!std::filesystem::is_directory("/dev/shm"))
        pattern = "/tmp/pqkryvos-circuits-XXXXXX";
    char *created = mkdtemp(pattern.data());
    if (!created)
        throw std::runtime_error("cannot create RAM workspace directory");
    return std::filesystem::path(created);
#else
    const auto pid = static_cast<unsigned long>(GetCurrentProcessId());
    static std::size_t counter = 0;
    const auto dir = std::filesystem::temp_directory_path() /
                     ("pqkryvos-circuits-" + std::to_string(pid) + "-" +
                      std::to_string(++counter));
    std::filesystem::create_directories(dir);
    return dir;
#endif
}

} // namespace

std::filesystem::path proof_program_path() {
    static std::mutex lock;
    static std::filesystem::path cached;
    std::lock_guard guard(lock);
    if (cached.empty()) {
#ifndef _WIN32
        cached = materialize_memfd("bin/pqvote-proof", "pqvote-proof");
#else
        cached = windows_bin_dir() / "pqvote-proof.exe";
#endif
    }
    return cached;
}

std::filesystem::path circom_program_path() {
    static std::mutex lock;
    static std::filesystem::path cached;
    std::lock_guard guard(lock);
    if (cached.empty()) {
#ifndef _WIN32
        cached = materialize_memfd("bin/circom", "circom");
#else
        cached = windows_bin_dir() / "circom.exe";
#endif
    }
    return cached;
}

CircuitWorkspace::CircuitWorkspace() {
    root_path = create_ram_directory();
    circuits_path = root_path / "circuits";
    library_path = root_path / "libs";
    std::filesystem::create_directories(circuits_path);
    std::filesystem::create_directories(library_path / "circomlib/circuits");
    try {
        for (std::size_t i = 0; i < kEmbeddedAssetCount; ++i) {
            const std::string_view name = kEmbeddedAssets[i].name;
            if (name.rfind("circuits/", 0) != 0 &&
                name.rfind("libs/", 0) != 0)
                continue;
            const auto target = root_path / std::filesystem::path(name);
            std::filesystem::create_directories(target.parent_path());
            const auto content = decompress_asset(kEmbeddedAssets[i]);
            std::ofstream out(target, std::ios::binary | std::ios::trunc);
            if (!out ||
                !out.write(content.data(),
                           static_cast<std::streamsize>(content.size())))
                throw std::runtime_error("cannot unpack circuit: " +
                                         target.string());
        }
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove_all(root_path, ignored);
        throw;
    }
}

CircuitWorkspace::~CircuitWorkspace() {
    if (!root_path.empty()) {
        std::error_code ignored;
        std::filesystem::remove_all(root_path, ignored);
    }
}

} // namespace pqkryvos::bundle
