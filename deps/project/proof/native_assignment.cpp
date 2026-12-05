/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/native_assignment.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Pomenovane vstupy, bitove rozklady a linearne vztahy R1CS.
 * Vyuzite zdroje:
 * - Circom: https://docs.circom.io/
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/

#include "native_assignment.h"
#include "json.hpp"

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace proof {
namespace {
using Field = AssignmentField;
using Names = std::unordered_map<std::string, std::size_t>;
using Removed = std::unordered_set<std::string>;
using Combination = libiop::linear_combination<Field>;
constexpr std::uint64_t modulus = 18446744069414584321ULL;

/** Aktivne vodice a nazvy nahradene konstantou optimalizatorom Circomu. */
struct CircuitSymbols {
    Names active; // Pomenovane vodice so skutocnym R1CS indexom.
    Removed removed; // Signaly, ktore optimalizacia Circomu eliminovala.
};

/**
 * Nacitanie skutocneho indexu vodica z druheho stlpca .sym.
 * @param path - Symboly Circom.
 * @param wires - Pocet hodnot vratane konstanty.
 * @return Aktivne vodice a mena nahradene konstantami pri optimalizacii.
 */
CircuitSymbols read_symbols(const std::string &path, std::size_t wires) {
    std::ifstream input(path);
    if (!input)
        throw std::runtime_error("cannot read circuit symbols");
    CircuitSymbols symbols;
    std::string line;
    while (std::getline(input, line)) {
        const auto first = line.find(',');
        const auto second = line.find(',', first + 1);
        const auto third = line.find(',', second + 1);
        if (first == std::string::npos || second == std::string::npos ||
            third == std::string::npos)
            throw std::runtime_error("invalid circuit symbol row");
        const auto index =
            std::stoll(line.substr(first + 1, second - first - 1));
        const auto name = line.substr(third + 1);
        if (index < 0) {
            symbols.removed.insert(name);
            continue;
        }
        if (static_cast<std::size_t>(index) >= wires)
            throw std::runtime_error("symbol index is outside R1CS");
        symbols.active.emplace(name, static_cast<std::size_t>(index));
    }
    return symbols;
}

/**
 * Stav vypoctu jednotlivych hodnot; neznama hodnota sa neodhaduje nulou.
 */
struct Values {
    std::vector<Field> data; // Hodnoty vratane konstanty 1 na indexe 0.
    std::vector<bool> known; // true az po zadani alebo odvodeni hodnoty.

    explicit Values(std::size_t size)
        : data(size, Field::zero()), known(size, false) {
        assign(0, Field::one());
    }

    /**
     * Priradenie hodnoty s kontrolou konfliktu medzi aliasmi symbolov.
     * @return true iba pri prvom priradeni danemu vodicu.
     */
    bool assign(std::size_t index, const Field &value) {
        if (known.at(index)) {
            if (data[index] != value)
                throw std::runtime_error("conflicting circuit signal values");
            return false;
        }
        data[index] = value;
        known[index] = true;
        return true;
    }
};

/**
 * Nacitanie vstupov bez zaokruhlenia 64-bitovych koeficientov.
 * @param path - Sukromny JSON so vstupmi a ocakavanymi vystupmi.
 * @param symbols - Aktivne a optimalizaciou odstranene mena signalov.
 * @param values - Vystupny stav priradeni.
 */
void read_inputs(const std::string &path,
                 const CircuitSymbols &symbols,
                 Values &values) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input || input.tellg() < 0 || input.tellg() > 64 * 1024 * 1024)
        throw std::runtime_error("native circuit inputs exceed file limit");
    input.seekg(0);
    const auto document = nlohmann::json::parse(input);
    if (!document.is_object())
        throw std::runtime_error("native circuit inputs must be a map");
    for (const auto &[name, value] : document.items()) {
        if (!value.is_string())
            throw std::runtime_error("unknown or invalid circuit input: " +
                                     name);
        const auto text = value.get<std::string>();
        if (text.empty() || text.size() > 20 ||
            !std::all_of(text.begin(),
                         text.end(),
                         [](unsigned char c) {
                             return c >= '0' && c <= '9';
                         }) ||
            std::stoull(text) >= modulus)
            throw std::runtime_error("noncanonical native circuit input");

        const auto symbol = symbols.active.find(name);
        if (symbol == symbols.active.end()) {
            if (symbols.removed.contains(name)) {
                // Index -1 znamena, ze Circom nepriradil signalu R1CS premennu.
                continue;
            }
            throw std::runtime_error("unknown or invalid circuit input: " +
                                     name);
        }
        values.assign(symbol->second, Field(text.c_str()));
    }
}

/**
 * Doplnenie vystupov komponentov Num2Bits z uz znameho vstupu.
 * Num2Bits rozpozna cez skalarny .in a vektor .out[i], IsZero cez .inv.
 * Kazdy takto odvodeny vodic este overuje konecna kontrola celeho R1CS.
 * @return true, ak sa doplnil aspon jeden novy vodic.
 */
bool fill_bits(const Names &names, Values &values) {
    bool changed = false;
    for (const auto &[name, wire] : names) {
        // IsZero pouziva pomocnu inverziu; pri nule je kanonicky 0.
        if (name.ends_with(".inv") && !values.known[wire]) {
            const auto input =
                names.find(name.substr(0, name.size() - 4) + ".in");
            if (input != names.end() && values.known[input->second]) {
                const auto value = values.data[input->second];
                changed |= values.assign(
                    wire, value.is_zero() ? Field::zero() : value.inverse());
            }
        }
        const auto marker = name.rfind(".out[");
        if (marker == std::string::npos || values.known[wire])
            continue;
        const auto component = name.substr(0, marker);
        // Nas Num2Bits ma skalarny .in a bitove .out[i]. GoldFFT
        // ma .in[i], preto sa jeho koeficienty netretuju ako bity.
        const auto input = names.find(component + ".in");
        if (input == names.end() || !values.known[input->second])
            continue;
        const auto bit = std::stoull(name.substr(marker + 5));
        if (bit >= 64)
            throw std::runtime_error("unsupported native bit decomposition");
        // Slova GMP su na podporovanych platformach 64-bitove, kym unsigned
        // long ma vo Windows iba 32 bitov. Citaj priamo slovo bez skratenia.
        static_assert(GMP_NUMB_BITS == 64);
        const auto raw = static_cast<std::uint64_t>(
            values.data[input->second].as_bigint().data[0]);
        changed |= values.assign(wire, Field((raw >> bit) & 1));
    }
    return changed;
}

/**
 * Rozklad linearnej kombinacie na znamu cast a koeficient neznameho.
 * @param combination - Jedna strana podmienky R1CS.
 * @param values - Zname priradenia.
 * @param missing - Jediny neznamy index v tejto podmienke.
 * @return Dvojica (znama cast, koeficient pri missing).
 */
std::pair<Field, Field> split(const Combination &combination,
                              const Values &values,
                              std::size_t missing) {
    Field constant = Field::zero(), coefficient = Field::zero();
    for (const auto &term : combination.terms) {
        if (term.index_ == missing)
            coefficient += term.coeff_;
        else
            constant += term.coeff_ * values.data[term.index_];
    }
    return {constant, coefficient};
}

/**
 * Doplnenie jedinej neznamej, ak podmienka nezavisi od jej stvorca.
 * Pri viacerych neznamych alebo nejednoznacnej rovnici zostane nezmenena.
 * @return true iba po odvodeni novej jednoznacnej hodnoty.
 */
bool fill_constraint(const libiop::r1cs_constraint<Field> &constraint,
                     Values &values) {
    std::size_t missing = 0;
    for (const auto *combination :
         {&constraint.a_, &constraint.b_, &constraint.c_})
        for (const auto &term : combination->terms)
            if (!values.known.at(term.index_)) {
                if (missing && missing != term.index_)
                    return false;
                missing = term.index_;
            }
    if (!missing)
        return false;
    const auto [a0, a1] = split(constraint.a_, values, missing);
    const auto [b0, b1] = split(constraint.b_, values, missing);
    const auto [c0, c1] = split(constraint.c_, values, missing);
    if (!(a1 * b1).is_zero())
        return false;
    const auto coefficient = a1 * b0 + a0 * b1 - c1;
    if (coefficient.is_zero())
        return false;
    return values.assign(missing, (c0 - a0 * b0) * coefficient.inverse());
}
} // namespace

libiop::r1cs_variable_assignment<AssignmentField>
native_assignment(const libiop::r1cs_constraint_system<AssignmentField> &r1cs,
                  const std::string &symbols,
                  const std::string &inputs) {
    Values values(r1cs.num_variables() + 1);
    const auto symbols_by_name = read_symbols(symbols, values.data.size());
    read_inputs(inputs, symbols_by_name, values);
    const auto &names = symbols_by_name.active;
    bool changed;
    do {
        changed = fill_bits(names, values);
        for (const auto &constraint : r1cs.constraints_)
            changed |= fill_constraint(constraint, values);
    } while (changed);
    for (const auto &constraint : r1cs.constraints_)
        for (const auto *combination :
             {&constraint.a_, &constraint.b_, &constraint.c_})
            for (const auto &term : combination->terms)
                if (!values.known[term.index_]) {
                    std::string signal;
                    for (const auto &[name, wire] : names)
                        if (wire == term.index_) {
                            signal = name;
                            break;
                        }
                    throw std::runtime_error(
                        "native generator could not derive wire: " + signal);
                }
    libiop::r1cs_variable_assignment<Field> out(values.data.begin() + 1,
                                                values.data.end());
    // Vsetky bitove a nelinearne podmienky overujeme aj po dopoctoch.
    if (!r1cs.is_satisfied(out)) {
        for (std::size_t i = 0; i < r1cs.constraints_.size(); ++i) {
            const auto &constraint = r1cs.constraints_[i];
            auto evaluate = [&](const Combination &combination) {
                Field value = Field::zero();
                for (const auto &term : combination.terms)
                    value += term.coeff_ * values.data[term.index_];
                return value;
            };
            if (evaluate(constraint.a_) * evaluate(constraint.b_) !=
                evaluate(constraint.c_)) {
                std::string signals;
                for (const auto *combination :
                     {&constraint.a_, &constraint.b_, &constraint.c_})
                    for (const auto &term : combination->terms)
                        for (const auto &[name, wire] : names)
                            if (wire == term.index_)
                                signals += " " + name;
                throw std::runtime_error("native R1CS constraint " +
                                         std::to_string(i) +
                                         " is unsatisfied:" + signals);
            }
        }
        throw std::runtime_error("native inputs do not satisfy circuit R1CS");
    }
    return out;
}
} // namespace proof
