/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/setup.h
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Rozhranie pripravy parametrov volieb, kompilacie obvodov Circom
 * priamo v pamati a podpisania nemenneho manifestu setup.json.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/

#ifndef PQVOTE_SETUP_H
#define PQVOTE_SETUP_H

#include "pqkryvos.h"

#include <array>
#include <cstddef>
#include <string>

namespace pqkryvos::setup {

/**
 * Kompletnou jednorazovou operaciou pripravi nove volby v cielovom priecinku.
 *
 * Proces:
 * 1. Vygeneruje verejnu maticu BDLOP a kluce vsetkych ucastnikov.
 * 2. Rozbali vnorene obvody do RAM a skompiluje 5 obvodov cez vnoreny Circom.
 * 3. Zahasuje vsetky artefakty a vnoreny pqvote-proof a podpise setup.json.
 *
 * @param directory - Novy, neexistujuci priecinok pre artefakty volieb.
 * @param eligible_count - Pocet opravnenych volicov (1 az 1000).
 * @param public_tally - true pre verejne pocty kandidatov, false pre skryte.
 * @param candidates - Nazvy troch kandidatov ulozene v podpisanom manifeste.
 */
void prepare_election(
    const Path &directory,
    std::size_t eligible_count,
    bool public_tally,
    const std::array<std::string, 3> &candidates = {
        "Kandidat 0", "Kandidat 1", "Kandidat 2"});

/**
 * Rozhranie prikazoveho riadka pre pripravu volieb (--setup).
 * @param argc - Pocet argumentov za prepinacom --setup.
 * @param argv - Pole argumentov.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri chybnom pouziti.
 */
int run_cli(int argc, char **argv);

} // namespace pqkryvos::setup

#endif
