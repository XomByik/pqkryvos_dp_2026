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
 * Platnost hlasovacieho listka pre volby do NR SR.
 *
 * Prvych 755 binarnych udajov je ulozenych po piatich v 11-bitovych
 * poliach: 5 stran a 5 x 150 kandidatov. Jednotlive hlasy su 0/1,
 * preto sucet najviac 1000 listkov v kazdom poli nepretecie do pola
 * dalsieho udaja. Preferencie patria iba zvolenej strane a su najviac 4.
 */
template FullParliamentBallot(key) {
    signal input message[486];
    signal input randomness[13][486];
    signal input ballot_id[4];
    signal input ballot_id_bits[4][32];
    signal input selection[755];
    signal output commitment[7][486];
    var party_sum = 0;
    var preference_sum = 0;

    for (var word = 0; word < 151; word++) {
        var packed = 0;
        var factor = 1;
        for (var slot = 0; slot < 5; slot++) {
            var index = word * 5 + slot;
            selection[index] * (selection[index] - 1) === 0;
            packed += selection[index] * factor;
            factor *= 2048;
        }
        message[word] === packed;
    }

    for (var index = 0; index < 5; index++) {
        party_sum += selection[index];
    }
    party_sum === 1;
    for (var index = 0; index < 750; index++) {
        var selected = selection[5 + index];
        var party = index \ 150;
        selected * (1 - selection[party]) === 0;
        preference_sum += selected;
    }
    component preference_limit = LessEqThan(3);
    preference_limit.in[0] <== preference_sum;
    preference_limit.in[1] <== 4;
    preference_limit.out === 1;

    for (var index = 151; index < 486; index++) {
        message[index] === 0;
    }
    for (var index = 0; index < 4; index++) {
        var packed_id = 0;
        var factor = 1;
        for (var bit = 0; bit < 32; bit++) {
            ballot_id_bits[index][bit] *
                (ballot_id_bits[index][bit] - 1) === 0;
            packed_id += ballot_id_bits[index][bit] * factor;
            factor *= 2;
        }
        ballot_id[index] === packed_id;
    }
    component check = CheckedCommitment(key, 3);
    check.message <== message;
    check.randomness <== randomness;
    commitment <== check.commitment;
}

/** Verejne overenie 755 agregovanych poctov a spravneho zaviazania. */
template FullParliamentResult(key) {
    signal input message[486];
    signal input randomness[13][486];
    signal input count;
    signal input tally[151];
    signal output commitment[7][486];
    signal digits[151][5];
    component word_bits[151];
    component limits[151][5];
    component count_bits = Num2Bits(10);
    component count_limit = LessThan(10);
    count_bits.in <== count;
    count_limit.in[0] <== count;
    count_limit.in[1] <== 1001;
    count_limit.out === 1;

    for (var word = 0; word < 151; word++) {
        tally[word] === message[word];
        word_bits[word] = Num2Bits(55);
        word_bits[word].in <== tally[word];
        for (var slot = 0; slot < 5; slot++) {
            var value = 0;
            var factor = 1;
            for (var bit = 0; bit < 11; bit++) {
                value += word_bits[word].out[slot * 11 + bit] * factor;
                factor *= 2;
            }
            digits[word][slot] <== value;
            limits[word][slot] = LessEqThan(11);
            limits[word][slot].in[0] <== value;
            limits[word][slot].in[1] <== count;
            limits[word][slot].out === 1;
        }
    }
    for (var index = 151; index < 486; index++) {
        message[index] === 0;
    }
    component check = CheckedCommitment(key, 3000);
    check.message <== message;
    check.randomness <== randomness;
    commitment <== check.commitment;
}
