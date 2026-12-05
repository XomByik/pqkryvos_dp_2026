/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/board.h
 * Verzia: 0.4.0
 * Datum: 05.12.2026
 * Autor: Kamil Berecky (autor projektu)
 *
 * Popis: Verejne rozhranie autentifikovanej volebnej nastenky.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/

#ifndef PQVOTE_BOARD_H
#define PQVOTE_BOARD_H

#include "pqkryvos.h"

namespace pqkryvos {
class Node;
} // namespace pqkryvos

namespace pqkryvos::board {

/**
 * Vrati podpisany aktualny stav verejnej nastenky.
 * @param node - Autorita 0 hostujuca nastenku.
 * @return Podpisany objekt typu board.
 * Vynimky: std::runtime_error, ak uzol nehostuje nastenku.
 */
Json snapshot(const Node &node);

/**
 * Ukonci prijem hlasov a prepne nastenku do kontrolnej fazy.
 * @param node - Autorita 0 hostujuca nastenku.
 * @return Podpisany stav nastenky v faze checking.
 */
Json close(Node &node);

/**
 * Zaregistruje podpisaneho volica na nastenku vratane idempotentneho retry.
 *
 * Proces:
 * 1. Overi podpis volica, opravnenost a dokaz platnosti hlasu.
 * 2. Pri presnej zhode s uz prijatym zaznamom vrati povodne potvrdenie.
 * 3. Inak overi otvorenu fazu hlasovania, ulozi zaznam a vrati potvrdenie.
 *
 * @param node - Autorita 0 hostujuca nastenku.
 * @param record - Podpisany balicek hlasu.
 * @return Podpisane registracne potvrdenie s poziciou na nastenke.
 */
Json cast(Node &node, const Json &record);

/**
 * Prijme verejne overitelnu namietku voci neplatnej obalke v kontrolnej faze.
 * @param node - Autorita 0 hostujuca nastenku.
 * @param complaint - Podpisana namietka s dokazom dekriptovania ML-KEM.
 * @return Potvrdenie prijatia namietky.
 */
Json complain(Node &node, const Json &complaint);

/**
 * Uzavrie konecnu sadu hlasov po predlozeni troch zhodnych potvrdeni ACK.
 * @param node - Autorita 0 hostujuca nastenku.
 * @param acks - Pole troch podpisanych ACK autorit 0, 1 a 2.
 * @return Podpisany uzavrety stav nastenky v faze sealed.
 */
Json seal(Node &node, const Json &acks);

} // namespace pqkryvos::board

#endif
