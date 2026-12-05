/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/client.h
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Rozhranie klientskeho programu volica, uzavretia a overovania.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/

#ifndef PQVOTE_CLIENT_H
#define PQVOTE_CLIENT_H

#include "pqkryvos.h"

#include <optional>
#include <string>

namespace pqkryvos::client {

/**
 * Postkvantovy HTTPS prenos s overenim certifikatu CA a nazvu servera.
 * @param url - Adresa uzla so schemou https://.
 * @param ca - Doveryhodny certifikat lokalnej CA.
 * @param path - API endpoint (napr. /v2/board).
 * @param body - nullopt pre GET, inak JSON telo pre POST.
 * @param allow_missing - Pre GET /v2/result vrati null pri HTTP 404.
 * @return Parsovana JSON odpoved servera.
 */
Json request(const std::string &url,
             const Path &ca,
             const std::string &path,
             const std::optional<Json> &body = std::nullopt,
             bool allow_missing = false);

/**
 * Vytvori hlas, overi ho, odosle na nastenku a ulozi registracne potvrdenie.
 * @param protocol - Inicializovany protokol z verejnych artefaktov.
 * @param voter - Identifikator opravneneho volica (napr. voter-001).
 * @param voter_sk - Cesta k tajnemu podpisovemu klucu volica.
 * @param choice - Zvoleny kandidat (0, 1 alebo 2).
 * @param ballot_out - Cesta na ulozenie balicka hlasu.
 * @param ca - Certifikat CA pre HTTPS komunikaciu.
 * @param receipt_out - Cesta na ulozenie podpisanej uctenky.
 */
void create_and_cast(Protocol &protocol,
                     const std::string &voter,
                     const Path &voter_sk,
                     std::size_t choice,
                     const Path &ballot_out,
                     const Path &ca,
                     const Path &receipt_out);

/**
 * Uzavrie hlasovanie, sprostredkuje kontrolu, agregaciu a overi vysledok.
 * @param protocol - Inicializovany protokol.
 * @param ca - Certifikat CA pre HTTPS komunikaciu.
 * @param authority_sk - Tajny administrativny kluc volebnej autority.
 * @param result_out - Cesta na ulozenie overeneho vysledku.
 * @return Overeny suhrn vysledku volieb.
 */
Json finish_and_save(Protocol &protocol,
                     const Path &ca,
                     const Path &authority_sk,
                     const Path &result_out);

/**
 * Verejne overenie ulozeneho vysledku a volitelnej uctenky.
 * @param protocol - Inicializovany protokol.
 * @param result_path - Cesta k suboru vysledku.
 * @param receipt_path - Volitelna cesta k potvrdeniu volica.
 * @return Overeny suhrn vysledku.
 */
Json verify_saved(Protocol &protocol,
                  const Path &result_path,
                  const std::optional<Path> &receipt_path = std::nullopt);

/**
 * Rozhranie prikazoveho riadka pre klientske operacie (--client).
 * @param argc - Pocet argumentov za prepinacom --client.
 * @param argv - Pole argumentov.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri chybnom pouziti.
 */
int run_cli(int argc, char **argv);

} // namespace pqkryvos::client

#endif
