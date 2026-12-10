/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: circuits/pqkryvos.circom
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Spolocne BDLOP vztahy pre hlas a verejne skryvanie suctu.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 * - Circom: https://docs.circom.io/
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
    if (bound == 3) {
        signal r2 <== value * value;
        signal t1 <== r2 * (r2 - 1);
        signal t2 <== (r2 - 4) * (r2 - 9);
        t1 * t2 === 0;
    } else if (bound < 3) {
        signal square;
        signal product[bound + 1];
        square <== value * value;
        product[0] <== value;
        for (var i = 1; i <= bound; i++) {
            product[i] <== product[i - 1] * (square - i * i);
        }
        product[bound] === 0;
    } else {
        var nbits = 1;
        var pow2 = 2;
        while (pow2 - 1 < 2 * bound) {
            nbits++;
            pow2 *= 2;
        }
        component bits = Num2Bits(nbits);
        bits.in <== value + bound;
        // Pre bound = 2^(nbits-1) - 1 (napr. 15, 31, ..., 2047) plati
        // 2 * bound + 1 == pow2 - 1, takze Num2Bits(nbits) sam zarucuje
        // value v [-bound, bound + 1] (bez LessThan).
        if (2 * bound + 1 != pow2 - 1) {
            component limit = LessThan(nbits);
            limit.in[0] <== value + bound;
            limit.in[1] <== 2 * bound + 1;
            limit.out === 1;
        }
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
template FullBallot(key, choices) {
    signal input message[486];
    signal input randomness[13][486];
    signal input ballot_id[4];
    signal input ballot_id_bits[4][32];
    signal output commitment[7][486];
    var sum = 0;
    for (var i = 0; i < choices; i++) {
        message[i] * (message[i] - 1) === 0;
        sum += message[i];
    }
    sum === 1;
    for (var i = choices; i < 486; i++) {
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
 * @param choices - Pocet kandidatov (2..486).
 * Hranica 3000 vyplyva z troch autorit a najviac 1000 hlasov.
 */
template FullResult(key, choices, max_voters) {
    signal input message[486];
    signal input randomness[13][486];
    signal input count;
    signal output commitment[7][486];
    signal output winners[choices];
    var vbits = 1;
    var vmax = 2;
    while (vmax <= max_voters) {
        vbits++;
        vmax *= 2;
    }
    component count_bits = Num2Bits(vbits);
    component count_limit = LessThan(vbits + 1);
    component empty = IsZero();
    count_bits.in <== count;
    count_limit.in[0] <== count;
    count_limit.in[1] <== max_voters + 1;
    count_limit.out === 1;
    empty.in <== count;
    component range[choices];
    var sum = 0;
    for (var i = 0; i < choices; i++) {
        range[i] = Num2Bits(vbits);
        range[i].in <== message[i];
        sum += message[i];
    }
    sum === count;
    for (var i = choices; i < 486; i++) {
        message[i] === 0;
    }
    signal running_max[choices];
    running_max[0] <== message[0];
    component cmp[choices - 1];
    for (var i = 1; i < choices; i++) {
        cmp[i - 1] = LessThan(vbits + 1);
        cmp[i - 1].in[0] <== running_max[i - 1];
        cmp[i - 1].in[1] <== message[i];
        running_max[i] <== running_max[i - 1] +
            cmp[i - 1].out * (message[i] - running_max[i - 1]);
    }
    component eq[choices];
    for (var i = 0; i < choices; i++) {
        eq[i] = IsEqual();
        eq[i].in[0] <== message[i];
        eq[i].in[1] <== running_max[choices - 1];
        winners[i] <== eq[i].out * (1 - empty.out);
    }
    var rbits = 1;
    var rhalf = 1;
    while (rhalf - 1 < 3 * max_voters) {
        rbits++;
        rhalf *= 2;
    }
    var rbound = rhalf - 1;
    if (rbound > 3000) {
        rbound = 3 * max_voters;
    }
    component check = CheckedCommitment(key, rbound);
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
 * @param choices - Pocet kandidatov (2..486).
 */
template FullPublicResult(key, choices, max_voters) {
    signal input message[486];
    signal input randomness[13][486];
    signal input count;
    signal output commitment[7][486];
    signal output winners[choices];
    signal output counts[choices];
    component base = FullResult(key, choices, max_voters);
    base.message <== message;
    base.randomness <== randomness;
    base.count <== count;
    commitment <== base.commitment;
    winners <== base.winners;
    for (var i = 0; i < choices; i++) {
        counts[i] <== message[i];
    }
}
