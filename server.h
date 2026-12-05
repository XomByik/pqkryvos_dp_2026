/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: server.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Rozhranie autority a spolocnej nastenky.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_SERVER_NODE_H
#define PQVOTE_SERVER_NODE_H

#include "mlkem_relation.h"
#include "pqkryvos.h"
#include <mutex>

namespace pqkryvos {

/**
 * Jedna autorita vlastni iba svoj podpisovy a dekapsulacny kluc.
 * Autorita 0 navyse hostuje verejnu nastenku. Vsetky zapisy su serialne
 * pod zamkom, najprv atomicky na disk a az potom do aktivneho stavu.
 */
class Node {
public:
    Protocol protocol;       // Doveryhodny setup a overovatel dokazov.
    std::size_t index;       // Prijemca podielov, 0..2.
    std::string sign_secret; // Sukromny ML-DSA kluc tejto autority.
    std::string kem_secret;  // Sukromny ML-KEM kluc tejto autority.
    mlkem::SecretRelation kem_relation; // Privatne s a e, raz overene s pk.
    Path state_path;  // Sukromny stav s agregatom, opravnenia 0600.
    Json state;       // Verejna nastenka a oddelena sukromna inspekcia.
    std::mutex mutex; // Jeden zapis alebo dokazova operacia v jednom case.

    /**
     * Nacitanie autority a obnova jej vlastneho stavu pre rovnaky setup.
     * @param artifacts - Verejne parametre, obvody a manifest.
     * @param secrets - Priecinok iba tejto autority, sign.sk a kem.sk.
     * @param node - Index autority v manifeste.
     */
    Node(const Path &artifacts, const Path &secrets, std::size_t node);
    ~Node();

    /** Ulozenie navrhnuteho stavu; chyba zapisu nezmeni povodny stav. */
    void save(Json next);

    /**
     * Spravne podpisana administracna poziadavka pre konkretne API.
     * Kontext voleb a nazov operacie znemoznuju pouzitie na inom endpoint.
     * @param request - Prijaty podpisany objekt s operation a data.
     * @param operation - Presny nazov vykonavanej operacie.
     * @return Data az po overeni podpisu volebnej autority.
     */
    Json administrative(const Json &request, std::string_view operation);

    /**
     * Kontrola sukromneho podielu kazdeho nevyradeneho hlasu.
     *
     * Proces:
     * 1. Overi podpis nastenky, vsetky hlasy a predosle namietky.
     * 2. Otvori iba svoje obalky a porovna Com(x,r) so svojim c_k.
     * 3. Chybne otvorenia dolozi dokazom dekriptovania bez odhalenia dk.
     * 4. Ak niet chyby, ulozi sukromny agregat a podpise ACK spolocnej sady.
     */
    Json inspect(const Json &signed_board);

    /**
     * Sucet sa odovzdava iba v ML-KEM/GCM obalke urcenej autorite 0.
     * Verejne API neobsahuje otvorene pocty ani otvaraciu nahodnost.
     * Podpis a AAD zviazu agregat s uzlom a spolocnou uzavretou sadou.
     */
    Json aggregate(const Json &signed_board);

    /**
     * Rekonstrukcia agregatu v privatnom prostredi urcenej autority.
     *
     * Proces: Overi tri podpisy, otvori tri ML-KEM obalky, porovna kazde
     * otvaranie s agregatom zavazkov jeho autority a vytvori dokaz vitazov.
     * Verejny vysledok neobsahuje T ani r, iba vitazov a Ligero transcript.
     */
    Json result(const Json &data);
};

} // namespace pqkryvos

#endif
