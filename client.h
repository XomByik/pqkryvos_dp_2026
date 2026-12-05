/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: client.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: HTTPS rozhranie klienta volieb.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_CLIENT_H
#define PQVOTE_CLIENT_H

#include "pqkryvos.h"
#include <optional>

namespace pqkryvos::client {

/**
 * HTTPS prenos s povinnou kontrolou certifikatu a nazvu servera.
 * @param url - Povolena je iba schema https://.
 * @param ca - Doveryhodny certifikat CA alebo subor certifikatov.
 * @param path - Presny API endpoint.
 * @param body - nullopt pre GET, inak kanonicky JSON pre POST.
 * @param allow_missing - Iba pre GET vysledku: HTTP 404 sa vrati ako null.
 * @return Parsovana odpoved; chyba HTTPS alebo odmietnutie vyvola vynimku.
 */
Json request(const std::string &url,
             const Path &ca,
             const std::string &path,
             const std::optional<Json> &body = std::nullopt,
             bool allow_missing = false);

} // namespace pqkryvos::client

#endif
