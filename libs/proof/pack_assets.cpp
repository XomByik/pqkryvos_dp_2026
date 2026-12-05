/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: libs/proof/pack_assets.cpp
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Pomocny prekladovy nastroj na zabalenie zavislosti (pqvote-proof,
 * circom a obvody Circom) s kompresiou zstd do zdrojoveho suboru C++.
 * Vyuzite zdroje:
 * - zstd: https://github.com/facebook/zstd
 * Podrobnosti: docs/USAGE.md
 **********************************************************************/

#include <zstd.h>

#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

/** Nacita cely binarny subor do vektora bajtov. */
std::vector<std::uint8_t> read_file_bytes(const std::string &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
        throw std::runtime_error("cannot open asset file: " + path);
    const auto size = in.tellg();
    in.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
    if (!data.empty() &&
        !in.read(reinterpret_cast<char *>(data.data()), size))
        throw std::runtime_error("cannot read asset file: " + path);
    return data;
}

/** Zkomprimuje bajty algoritmom zstd pre kompaktny samostatny binarny obraz. */
std::vector<std::uint8_t>
compress_bytes(const std::vector<std::uint8_t> &raw) {
    const std::size_t bound = ZSTD_compressBound(raw.size());
    std::vector<std::uint8_t> packed(bound);
    const std::size_t written = ZSTD_compress(
        packed.data(), packed.size(), raw.data(), raw.size(), 9);
    if (ZSTD_isError(written))
        throw std::runtime_error("ZSTD_compress failed");
    packed.resize(written);
    return packed;
}

} // namespace

/**
 * Vygeneruje embedded_assets.cpp zo zadanych parov nazov=cesta.
 * @param argc - Najmenej 3 (program, vystup.cpp, prvy par).
 * @param argv - Vystupny .cpp subor a zoznam vnorenych suborov.
 * @return 0 pri uspechu, 1 pri chybe.
 */
int main(int argc, char **argv) {
    try {
        if (argc < 3) {
            std::cerr << "usage: pack-assets <out.cpp> <name=path>...\n";
            return 2;
        }
        std::ofstream out(argv[1], std::ios::trunc);
        if (!out)
            throw std::runtime_error("cannot create output file");

        out << "#include \"runtime_bundle.h\"\n"
            << "#include <cstddef>\n"
            << "#include <cstdint>\n\n"
            << "namespace pqkryvos::bundle {\nnamespace {\n";

        struct Entry {
            std::string name;
            std::string symbol;
            std::size_t compressed;
            std::size_t uncompressed;
        };
        std::vector<Entry> entries;

        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            const auto sep = arg.find('=');
            if (sep == std::string::npos || sep == 0)
                throw std::runtime_error("invalid asset spec: " + arg);
            const std::string name = arg.substr(0, sep);
            const std::string path = arg.substr(sep + 1);
            const auto raw = read_file_bytes(path);
            const auto packed = compress_bytes(raw);
            const std::string symbol = "kAssetData_" + std::to_string(i - 2);

            out << "alignas(16) const std::uint8_t " << symbol << "[] = {\n";
            for (std::size_t b = 0; b < packed.size(); ++b) {
                if (b % 16 == 0)
                    out << "    ";
                out << static_cast<unsigned>(packed[b]);
                if (b + 1 < packed.size())
                    out << ',';
                if (b % 16 == 15 || b + 1 == packed.size())
                    out << '\n';
            }
            out << "};\n";
            entries.push_back({name, symbol, packed.size(), raw.size()});
        }

        out << "} // namespace\n\n"
            << "const EmbeddedAsset kEmbeddedAssets[] = {\n";
        for (const auto &entry : entries) {
            out << "    {\"" << entry.name << "\", " << entry.symbol << ", "
                << entry.compressed << ", " << entry.uncompressed << "},\n";
        }
        out << "};\n\n"
            << "const std::size_t kEmbeddedAssetCount = " << entries.size()
            << ";\n\n"
            << "} // namespace pqkryvos::bundle\n";
        if (!out)
            throw std::runtime_error("failed writing embedded assets");
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "pack-assets error: " << error.what() << '\n';
        return 1;
    }
}
