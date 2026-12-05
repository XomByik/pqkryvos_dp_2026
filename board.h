/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: board.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Verejne operacie nastenky.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - cpp-httplib: https://github.com/yhirose/cpp-httplib
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_BOARD_H
#define PQVOTE_BOARD_H

#include "pqkryvos.h"

namespace pqkryvos {
class Node;
}

namespace pqkryvos::board {

/** Verejna nastenka je podpisana klucom uzla 0 zo setupu. */
Json snapshot(const Node &node);

/** Ukonci prijem hlasov a vrati podpisany stav kontrolnej fazy. */
Json close(Node &node);

/**
 * Prijatie hlasu na jednu kanonicku nastenku, vratane presnych retry.
 * Proces: Overi podpis a dokaz, preveri duplicity nad celym novym
 * zaznamom, ulozi ho a vrati podpisane potvrdenie s indexom zaznamu.
 * Retry existujuceho rovnakeho hlasu prejde overenim aj po uzavreti.
 */
Json cast(Node &node, const Json &record);

/** Prijatie iba verejne overitelnej namietky v kontrolnej faze. */
Json complain(Node &node, const Json &complaint);

/**
 * Uzavretie presnej sady vyzaduje ACK kazdej z troch autorit.
 * @param acks - Poradie autorit 0,1,2; vsetky viazu rovnaky board_hash.
 * Predosla kontrolna faza musi byt ukoncena; novy hlas uz nepribudne.
 */
Json seal(Node &node, const Json &acks);

} // namespace pqkryvos::board

#endif
