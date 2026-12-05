/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/include/field_transform.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Presna Fourierova transformacia nad polom Goldilocks.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_FIELD_TRANSFORM_H
#define PQVOTE_FIELD_TRANSFORM_H
#include <cstdint>
#include <vector>

namespace field {
/**
 * Presna radix-2 transformacia s primitivnym korenom odvodenym z 7.
 * @param values - Vstup aj vystup; kanonicke koeficienty Goldilocks.
 * @param inverse - true pre inverziu vratane delenia dlzkou.
 * Vynimky: Dlzka nie je mocninou 2 v rozsahu [2,1024].
 * Proces: Obrati bity indexov, pouzije motyliky a pripadne normalizuje.
 */
void transform(std::vector<std::uint64_t> &values, bool inverse = false);
} // namespace field
#endif
