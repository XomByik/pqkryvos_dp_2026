/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/runtime_bundle.h
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Rozbalenie vnorenych zavislosti (pqvote-proof, circom a obvody
 * Circom) priamo do operacnej pamate (memfd a /dev/shm) za behu.
 * Vyuzite zdroje:
 * - Linux memfd_create: https://man7.org/linux/man-pages/man2/memfd_create.2
 * - zstd: https://github.com/facebook/zstd
 * Podrobnosti: docs/USAGE.md
 **********************************************************************/

#ifndef PQVOTE_RUNTIME_BUNDLE_H
#define PQVOTE_RUNTIME_BUNDLE_H

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace pqkryvos::bundle {

/**
 * Vnoreny binarny alebo textovy zaznam komprimovany algoritmom zstd.
 * Polia data a compressed_size ukazuju do statickeho pola v binarnej casti.
 */
struct EmbeddedAsset {
    const char *name;               // Relativny nazov vnoreneho suboru.
    const std::uint8_t *data;       // Komprimovane bajty zstd.
    std::size_t compressed_size;    // Velkost komprimovanych dat v bajtoch.
    std::size_t uncompressed_size;  // Povodna velkost pred kompresiou.
};

/**
 * Vrati cestu k nativnemu dokazovaciemu programu rozbalenemu v RAM.
 *
 * Proces:
 * 1. Pri prvom volani dekomprimuje vnoreny pqvote-proof do memfd.
 * 2. Zapeceati pamatovy deskriptor proti zapisu (F_SEAL_WRITE).
 * 3. Vrati cestu /proc/self/fd/<fd> platnu pocas celeho behu procesu.
 *
 * @return Cesta k spustitelnemu obrazu v operacnej pamati.
 * Vynimky: std::runtime_error pri chybe dekompresie alebo memfd.
 */
std::filesystem::path proof_program_path();

/**
 * Vrati cestu k vnorenej binarke Circom rozbalenej priamo v RAM.
 *
 * @return Cesta /proc/self/fd/<fd> k spustitelnemu kompilatoru Circom.
 * Vynimky: std::runtime_error pri chybe dekompresie alebo memfd.
 */
std::filesystem::path circom_program_path();

/**
 * Docasny pracovny priestor v RAM (/dev/shm) so vsetkymi obvodmi Circom.
 * Destruktor vzdy bezpecne odstrani rozbalene zdroje po skonceni setupu.
 */
class CircuitWorkspace {
public:
    /**
     * Rozbali vnorene .circom subory do docasneho priecinka v RAM.
     * Vynimky: std::runtime_error pri chybe vytvorenia alebo zapisu.
     */
    CircuitWorkspace();

    /** Odstrani vsetky docasne subory obvodov z operacnej pamate. */
    ~CircuitWorkspace();

    CircuitWorkspace(const CircuitWorkspace &) = delete;
    CircuitWorkspace &operator=(const CircuitWorkspace &) = delete;

    /** Korenovy priecinok s pqkryvos.circom a mlkem_decryption.circom. */
    const std::filesystem::path &circuits_dir() const { return circuits_path; }

    /** Korenovy priecinok kniznice circomlib pre prepinac -l. */
    const std::filesystem::path &library_dir() const { return library_path; }

private:
    std::filesystem::path root_path;     // Docasny priecinok v /dev/shm.
    std::filesystem::path circuits_path; // Podpriecinok vlastnych obvodov.
    std::filesystem::path library_path;  // Podpriecinok kniznice circomlib.
};

/** Pole vnorenych zdrojov generovane pri preklade do embedded_assets.cpp. */
extern const EmbeddedAsset kEmbeddedAssets[];

/** Pocet zaznamov v poli kEmbeddedAssets. */
extern const std::size_t kEmbeddedAssetCount;

} // namespace pqkryvos::bundle

#endif
