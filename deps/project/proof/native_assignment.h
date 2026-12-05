/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/proof/native_assignment.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Nativne doplnenie pomocnych hodnot pre vlastne R1CS obvody.
 * Vyuzite zdroje:
 * - Circom: https://docs.circom.io/
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/

#ifndef PQVOTE_NATIVE_ASSIGNMENT_H
#define PQVOTE_NATIVE_ASSIGNMENT_H

#include "fast_goldilocks.hpp"
#include <libiop/relations/r1cs.hpp>
#include <string>

namespace proof {
using AssignmentField = libff::goldilocks_Fp;

/**
 * Doplnenie pomocnych hodnot pri zachovani vsetkych podmienok R1CS.
 *
 * Proces: Nacita symboly O0 alebo O1 a kanonicke pomenovane vstupy.
 * Vstup ignoruje iba vtedy, ked ho Circom v .sym oznacil indexom -1;
 * optimalizator ho nahradil alebo odstranil. Doplni bitove rozklady a
 * jednoznacne linearne vztahy. Neriesi vseobecne kvadraticke rovnice
 * ani nevybera nejednoznacne korene. Pred vratenim preveri cele R1CS.
 * @param r1cs - Skutocne podmienky obvodu, vratane velkosti vstupov.
 * @param symbols - Subor Circom .sym zo zostavenia --O0 alebo --O1.
 * @param inputs - JSON mapa nazov signalu -> kanonicky desiatkovy retazec.
 * @return Vlastneny vektor verejnych a sukromnych hodnot bez konstanty 1.
 * Vynimky: Chyba formatu, konflikt hodnot, nevyrieseny aktivny vodic
 * alebo nesplnene podmienky. Vektor obsahuje citlive sukromne hodnoty.
 */
libiop::r1cs_variable_assignment<AssignmentField>
native_assignment(const libiop::r1cs_constraint_system<AssignmentField> &r1cs,
                  const std::string &symbols,
                  const std::string &inputs);
} // namespace proof

#endif
