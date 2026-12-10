/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/server.h
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky
 *
 * Popis: Rozhranie scitacej autority, jej HTTPS servera a stavu.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 **********************************************************************/

#ifndef PQVOTE_SERVER_NODE_H
#define PQVOTE_SERVER_NODE_H

#include "mlkem_relation.h"
#include "pqkryvos.h"

#include <atomic>
#include <mutex>
#include <string>

namespace pqkryvos {

/**
 * Jedna scitacia autorita vlastni iba svoj podpisovy a dekapsulacny kluc.
 * Autorita 0 navyse hostuje verejnu nastenku. Vsetky zapisy su serialne
 * pod zamkom, najprv atomicky na disk a az potom do aktivneho stavu.
 */
class Node {
public:
    Protocol protocol;                  // Overeny setup a dokazovy kontext.
    std::size_t index;                  // Index autority v manifeste (0..2).
    std::string sign_secret;            // Sukromny ML-DSA kluc autority.
    std::string kem_secret;             // Sukromny ML-KEM kluc autority.
    mlkem::SecretRelation kem_relation; // Sukromne s, e overene voci pk.
    Path state_path;                    // Stavovy subor s pravami 0600.
    Path meta_path;                     // Male metadata stavu bez hlasov.
    Path ballots_path;                  // Nemenne hlasy (bez ZSTD).
    Path result_path;                   // Samostatny vysledok volieb.
    Json state;                         // Verejna nastenka a sukromny stav.
    std::string cached_board_hash;      // Aktualny digest state["board"].
    std::string inspected_board_hash;   // Hash poslednej overenej nastenky.
    Json inspected_board;               // Lokalna kopia nastenky v RAM.
    std::mutex mutex;                   // Serializacia zapisov a dokazov.

    /**
     * Nacita kluce autority a obnovi jej stav pre rovnaky manifest volieb.
     * @param artifacts - Priecinok verejnych parametrov a obvodov.
     * @param secrets - Priecinok tajnych klucov (sign.sk a kem.sk).
     * @param node - Index autority (0 az 2).
     */
    Node(const Path &artifacts, const Path &secrets, std::size_t node);

    /** Bezpecne vymaze sukromne kluce z operacnej pamate. */
    ~Node();

    /** Atomicky ulozi male metadata stavu na disk a potom aktualizuje pamat. */
    void save(Json next);
    /** Ulozi male metadata stavu priamo zo state bez kopirovania hlasov. */
    void save_meta();
    /** Ulozi zoznam prijatych hlasov pri cast(). */
    void save_ballots();
    /** Ulozi konecny vysledok do samostatneho result.json. */
    void save_result(const Json &result);

    /**
     * Overi podpis administrativnej poziadavky volebnej autority.
     * @param request - Prijaty podpisany objekt s poliami operation a data.
     * @param operation - Presny nazov povolenej operacie endpointu.
     * @return Overeny objekt data.
     */
    const Json &administrative(const Json &request, std::string_view operation);

    /**
     * Skontroluje sukromne podiely vsetkych nevyradenych hlasov.
     * @param signed_board - Podpisany stav nastenky v kontrolnej faze.
     * @return Podpisane ACK alebo zoznam verejne overitelnych namietok.
     */
    Json inspect(const Json &signed_board);

    /**
     * Zasifruje agregovany podiel autority do obalky ML-KEM pre autoritu 0.
     * @param signed_board - Podpisany uzavrety stav nastenky.
     * @return Podpisany balicek so sifrovanym agregatom.
     */
    Json aggregate(const Json &signed_board);

    /**
     * Zrekonstruuje celkove pocty a vytvori Ligero dokaz vysledku.
     * @param data - Uzavreta nastenka a tri zasifrovane agregaty autorit.
     * @return Podpisany verejny vysledok volieb.
     */
    Json result(const Json &data);
};

namespace server {

/**
 * Spusti HTTPS server jednej autority na 127.0.0.1 a danom porte.
 * @param artifacts - Priecinok verejnych parametrov a obvodov.
 * @param secrets - Priecinok tajnych klucov autority.
 * @param node_index - Index autority (0 az 2).
 * @param port - TCP port v rozsahu 1024..65535.
 * @param cert_path - Cesta k serverovemu certifikatu PEM.
 * @param key_path - Cesta k tajnemu TLS klucu PEM.
 * @param stop_flag - Volitelny priznak na ciste ukoncenie z ineho vlakna.
 * @param ready_flag - Volitelny priznak nastaveny po nastartovani servera.
 */
void run_node_server(const Path &artifacts,
                     const Path &secrets,
                     std::size_t node_index,
                     int port,
                     const Path &cert_path,
                     const Path &key_path,
                     std::atomic<bool> *stop_flag = nullptr,
                     std::atomic<bool> *ready_flag = nullptr);

/**
 * Rozhranie prikazoveho riadka pre rezim servera autority (--node).
 * @param argc - Pocet argumentov za prepinacom --node.
 * @param argv - Pole argumentov.
 * @return 0 pri uspechu, 1 pri chybe, 2 pri chybnom pouziti.
 */
int run_cli(int argc, char **argv);

} // namespace server
} // namespace pqkryvos

#endif
