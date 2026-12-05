/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/circuits/pqkryvos.circom
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Spolocne BDLOP vztahy pre hlas a verejne skryvanie suctu.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - Circom: https://docs.circom.io/
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/

pragma circom 2.2.3;

include "field_transform.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";

/**
 * Vynutenie centrovanej malej nahodnosti v Goldilocks poli.
 * @param bound - Maximalna absolutna hodnota koeficientu.
 */
template SignedBound(bound) {
    signal input value;
    if (bound <= 3) {
        signal square;
        signal product[bound + 1];
        square <== value * value;
        product[0] <== value;
        for (var i = 1; i <= bound; i++) {
            product[i] <== product[i - 1] * (square - i * i);
        }
        product[bound] === 0;
    } else {
        component bits = Num2Bits(13);
        component limit = LessThan(13);
        bits.in <== value + bound;
        limit.in[0] <== value + bound;
        limit.in[1] <== 2 * bound + 1;
        limit.out === 1;
    }
}

/**
 * Presny zavazok A*r + (0,x) podla rovnice (1) clanku.
 *
 * Konvolucia sa vypocita cez FFT dlzky 1024 bez zaokruhlovania.
 * Redukcia Phi_729 zachova presnu rovnicu zavazku z clanku.
 * @param key - FFT verejnej matice A1' a A2' zakodovana v obvode.
 * @param bound - Povolena centrovana velkost otvaracej nahodnosti.
 */
template CheckedCommitment(key, bound) {
    signal input message[486];
    signal input randomness[13][486];
    signal output commitment[7][486];
    component norm[13][486];
    for (var j = 0; j < 13; j++) {
        for (var s = 0; s < 486; s++) {
            norm[j][s] = SignedBound(bound);
            norm[j][s].value <== randomness[j][s];
        }
    }
    component transformed[7];
    for (var column = 0; column < 7; column++) {
        transformed[column] = GoldFFTGrouped(1024, 0);
        for (var i = 0; i < 1024; i++) {
            if (i < 486) {
                transformed[column].in[i] <== randomness[column][i];
            } else {
                transformed[column].in[i] <== 0;
            }
        }
    }
    component product[7];
    for (var row = 0; row < 7; row++) {
        product[row] = GoldFFTGrouped(1024, 1);
        for (var i = 0; i < 1024; i++) {
            var sum = 0;
            for (var column = 0; column < 7; column++) {
                if (row < 6 || column < 6) {
                    sum += key[row][column][i] * transformed[column].out[i];
                }
            }
            product[row].in[i] <== sum;
        }
        for (var s = 0; s < 486; s++) {
            var result = product[row].out[s] -
                         product[row].out[486 + (s % 243)];
            if (729 + s < 971) {
                result += product[row].out[729 + s];
            }
            if (row < 6) {
                result += randomness[7 + row][s];
            } else {
                result += randomness[6][s] + message[s];
            }
            commitment[row][s] <== result;
        }
    }
}

/**
 * Platnost jedneho hlasu voci suctu troch verejnych zavazkov.
 *
 * Podiely sa nezverejnuju. Otvaranie agregovaneho zavazku ma tri
 * nezavisle ternarne nahodnosti, preto je absolutna hranica 3.
 * @param key - Verejne parametre konkretnej volby.
 */
template FullBallot(key) {
    signal input message[486];
    signal input randomness[13][486];
    signal input ballot_id[4];
    signal input ballot_id_bits[4][32];
    signal output commitment[7][486];
    var sum = 0;
    for (var i = 0; i < 3; i++) {
        message[i] * (message[i] - 1) === 0;
        sum += message[i];
    }
    sum === 1;
    for (var i = 3; i < 486; i++) {
        message[i] === 0;
    }
    for (var i = 0; i < 4; i++) {
        var packed_id = 0;
        var factor = 1;
        for (var bit = 0; bit < 32; bit++) {
            ballot_id_bits[i][bit] * (ballot_id_bits[i][bit] - 1) === 0;
            packed_id += ballot_id_bits[i][bit] * factor;
            factor *= 2;
        }
        ballot_id[i] === packed_id;
    }
    component check = CheckedCommitment(key, 3);
    check.message <== message;
    check.randomness <== randomness;
    commitment <== check.commitment;
}

/**
 * Spravnost verejneho zoznamu vitazov bez odhalenia poctov hlasov.
 *
 * @param key - Rovnake parametre ako pri hlasovani.
 * Hranica 3000 vyplyva z troch autorit a najviac 1000 hlasov.
 */
template FullResult(key) {
    signal input message[486];
    signal input randomness[13][486];
    signal input count;
    signal output commitment[7][486];
    signal output winners[3];
    component count_bits = Num2Bits(10);
    component count_limit = LessThan(10);
    component empty = IsZero();
    count_bits.in <== count;
    count_limit.in[0] <== count;
    count_limit.in[1] <== 1001;
    count_limit.out === 1;
    empty.in <== count;
    component range[3];
    component limit[3];
    var sum = 0;
    for (var i = 0; i < 3; i++) {
        range[i] = Num2Bits(10);
        range[i].in <== message[i];
        limit[i] = LessEqThan(10);
        limit[i].in[0] <== message[i];
        limit[i].in[1] <== count;
        limit[i].out === 1;
        sum += message[i];
    }
    sum === count;
    for (var i = 3; i < 486; i++) {
        message[i] === 0;
    }
    component compare[3][2];
    signal unbeaten[3];
    for (var i = 0; i < 3; i++) {
        var offset = 0;
        for (var j = 0; j < 3; j++) {
            if (i != j) {
                compare[i][offset] = LessEqThan(10);
                compare[i][offset].in[0] <== message[j];
                compare[i][offset].in[1] <== message[i];
                offset++;
            }
        }
        unbeaten[i] <== compare[i][0].out * compare[i][1].out;
        winners[i] <== unbeaten[i] * (1 - empty.out);
    }
    component check = CheckedCommitment(key, 3000);
    check.message <== message;
    check.randomness <== randomness;
    commitment <== check.commitment;
}

/**
 * Spravnost verejneho vysledku s odhalenim presnych poctov kandidatov.
 *
 * Jednotlive hlasy volicov ostavaju utajene, zverejnuje sa iba agregovany
 * pocet hlasov pre kazdeho kandidata a indikatory vitazov.
 * @param key - Rovnake verejne parametre ako pri hlasovani.
 */
template FullPublicResult(key) {
    signal input message[486];
    signal input randomness[13][486];
    signal input count;
    signal output commitment[7][486];
    signal output winners[3];
    signal output counts[3];
    component base = FullResult(key);
    base.message <== message;
    base.randomness <== randomness;
    base.count <== count;
    commitment <== base.commitment;
    winners <== base.winners;
    for (var i = 0; i < 3; i++) {
        counts[i] <== message[i];
    }
}
