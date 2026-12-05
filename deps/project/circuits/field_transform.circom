/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/circuits/field_transform.circom
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Presna radix-2 FFT; vsetky operacie ostavaju v Goldilocks.
 * Vyuzite zdroje:
 * - Circom: https://docs.circom.io/
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
pragma circom 2.2.3;

/** Mocnenie konstanty v kompilacnom poli, nie v realnych cislach. */
function fieldPower(base, exponent) {
    var result = 1;
    // Porovnanie > v Circom je centrovane; exponent q-2 by bol zaporny.
    // Test nerovnosti zachovava jeho nezapornu binarnu reprezentaciu.
    while (exponent != 0) {
        if (exponent % 2 == 1) {
            result *= base;
        }
        base *= base;
        exponent = exponent \ 2;
    }
    return result;
}

/** Obratenie logaritmus(n) nizkych bitov indexu. */
function reversedIndex(index, levels) {
    var result = 0;
    for (var i = 0; i < levels; i++) {
        result = 2 * result + index % 2;
        index = index \ 2;
    }
    return result;
}

/**
 * Presna transformacia koeficientov; n je mocnina 2, 512 alebo 1024.
 * Inverzia pouziva opacny koren a delenie n v Goldilocks poli.
 * Pomocne motyliky su explicitne vodice, preto kompilator nevytvara
 * opakovane obrovske linearne kombinacie pri priamej konvolucii.
 */
template GoldFFT(n, inverse) {
    signal input in[n];
    signal output out[n];
    var levels = 0;
    for (var size = n; size > 1; size = size \ 2) {
        levels++;
    }
    var prime = 18446744069414584321;
    var root = fieldPower(7, (prime - 1) \ n);
    if (inverse == 1) {
        root = fieldPower(root, prime - 2);
    }
    signal stage[levels + 1][n];
    for (var i = 0; i < n; i++) {
        stage[0][i] <== in[reversedIndex(i, levels)];
    }
    var width = 2;
    for (var level = 1; level <= levels; level++) {
        var step = fieldPower(root, n \ width);
        for (var start = 0; start < n; start += width) {
            var twiddle = 1;
            for (var j = 0; j < width \ 2; j++) {
                stage[level][start + j] <==
                    stage[level - 1][start + j] +
                    twiddle * stage[level - 1][start + j + width \ 2];
                stage[level][start + j + width \ 2] <==
                    stage[level - 1][start + j] -
                    twiddle * stage[level - 1][start + j + width \ 2];
                twiddle *= step;
            }
        }
        width *= 2;
    }
    var scale = 1;
    if (inverse == 1) {
        scale = fieldPower(n, prime - 2);
    }
    for (var i = 0; i < n; i++) {
        out[i] <== stage[levels][i] * scale;
    }
}

/**
 * Presna FFT so skupinami najviac styroch radix-2 krokov.
 *
 * Kazdy vystup skupiny je presna linearna kombinacia vstupov. Zlucenie
 * nezavadza zaokruhlovanie ani nove predpoklady o polynome zavazku.
 * Povodna GoldFFT zostava pre obvod desifrovania ML-KEM.
 * @param n - Mocnina dvoch v poli Goldilocks.
 * @param inverse - 1 pre inverznu transformaciu, 0 pre priamu.
 */
template GoldFFTGrouped(n, inverse) {
    signal input in[n];
    signal output out[n];
    var levels = 0;
    for (var size = n; size > 1; size = size \ 2) {
        levels++;
    }
    var prime = 18446744069414584321;
    var root = fieldPower(7, (prime - 1) \ n);
    if (inverse == 1) {
        root = fieldPower(root, prime - 2);
    }
    var groups = (levels + 3) \ 4;
    var initial = levels - 4 * (groups - 1);
    signal stage[groups + 1][n];
    for (var i = 0; i < n; i++) {
        stage[0][i] <== in[reversedIndex(i, levels)];
    }
    var width = 1;
    for (var group = 0; group < groups; group++) {
        var bits = 4;
        if (group == 0) {
            bits = initial;
        }
        var block = 2 ** bits;
        width *= block;
        var subwidth = width \ block;
        for (var start = 0; start < n; start += width) {
            for (var j = 0; j < subwidth; j++) {
                for (var k = 0; k < block; k++) {
                    var sum = 0;
                    for (var t = 0; t < block; t++) {
                        var reverse = reversedIndex(t, bits);
                        var power = (n \ width) * j * reverse +
                                    (n \ block) * k * reverse;
                        sum += fieldPower(root, power) *
                               stage[group][start + j + t * subwidth];
                    }
                    stage[group + 1][start + j + k * subwidth] <== sum;
                }
            }
        }
    }
    var scale = 1;
    if (inverse == 1) {
        scale = fieldPower(n, prime - 2);
    }
    for (var i = 0; i < n; i++) {
        out[i] <== stage[groups][i] * scale;
    }
}
