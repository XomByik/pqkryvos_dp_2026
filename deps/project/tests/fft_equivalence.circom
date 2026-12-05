/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * Subor: deps/project/tests/fft_equivalence.circom
 * Verzia: 0.3.0
 * Datum: 15.11.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 * Popis: Rovnost povodnej a zlucenej transformacie v oboch smeroch.
 * Vyuzite zdroje: https://docs.circom.io/
 * Podrobnosti: deps/project/docs/TESTING.md
 ************************************************************************/
pragma circom 2.2.3;
include "../circuits/field_transform.circom";

/** Porovna vsetky vystupy pre rovnaky vektor prvkov pola. */
template CompareTransforms() {
    signal input data[1024];
    component original = GoldFFT(1024, 0);
    component grouped = GoldFFTGrouped(1024, 0);
    component originalInverse = GoldFFT(1024, 1);
    component groupedInverse = GoldFFTGrouped(1024, 1);
    for (var i = 0; i < 1024; i++) {
        original.in[i] <== data[i];
        grouped.in[i] <== data[i];
        originalInverse.in[i] <== data[i];
        groupedInverse.in[i] <== data[i];
    }
    for (var i = 0; i < 1024; i++) {
        original.out[i] === grouped.out[i];
        originalInverse.out[i] === groupedInverse.out[i];
    }
}
component main = CompareTransforms();
