/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: deps/project/circuits/mlkem_decryption.circom
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Dokaz kratkeho ML-KEM kluca a K-PKE.Decrypt bez jeho odhalenia.
 * Vyuzite zdroje:
 * - FIPS 203: https://doi.org/10.6028/NIST.FIPS.203
 * Podrobnosti: deps/project/docs/PQKRYVOS.md
 **********************************************************************/
pragma circom 2.2.3;
include "pqkryvos.circom";

/** Kanonicky zostatok modulo 3329, reprezentovany v Goldilocks. */
template KyberCoefficient() {
    signal input value;
    component bits = Num2Bits(12);
    component limit = LessThan(12);
    bits.in <== value;
    limit.in[0] <== value;
    limit.in[1] <== 3329;
    limit.out === 1;
}

/**
 * Cely podiel po redukcii modulo 3329, rozsah [-8192,8191].
 * Obmedzenie zabranuje rieseniu rovnice pomocou inverzie 3329 vo F_q.
 */
template KyberQuotient() {
    signal input value;
    component bits = Num2Bits(14);
    bits.in <== value + 8192;
}

/**
 * Vztah k pevnemu verejnemu klucu a konkretnemu ciphertextu.
 *
 * Proces:
 * 1. Kratke s a e su viazane rovnicou t = A*s + e mod 3329.
 * 2. Verejne u a v sa presne nasobia s rovnakym s.
 * 3. Centrovane celociselne podiely zviazu Goldilocks s modulom 3329.
 * 4. Reziduum sa zaokruhli podla Compress_1 na verejne bity m.
 * FO reencrypt a AES-GCM sa potom kontroluju verejne mimo obvodu.
 * @param matrix - FFT verejneho A, predpocitana z rho.
 * @param public_value - t z verejneho kluca v koeficientovej forme.
 */
template CorrectDecryption(matrix, public_value) {
    signal input secret[3][256];
    signal input error[3][256];
    signal input key_quotient[3][256];
    signal input dec_quotient[256];
    signal input residue[256];
    signal input u[3][256];
    signal input v[256];
    signal input message_bits[256];
    component secret_bound[3][256];
    component error_bound[3][256];
    component key_bound[3][256];
    component u_bound[3][256];
    component s_fft[3];
    component u_fft[3];
    for (var k = 0; k < 3; k++) {
        s_fft[k] = GoldFFT(512, 0);
        u_fft[k] = GoldFFT(512, 0);
        for (var i = 0; i < 256; i++) {
            secret_bound[k][i] = SignedBound(2);
            secret_bound[k][i].value <== secret[k][i];
            error_bound[k][i] = SignedBound(2);
            error_bound[k][i].value <== error[k][i];
            key_bound[k][i] = KyberQuotient();
            key_bound[k][i].value <== key_quotient[k][i];
            u_bound[k][i] = KyberCoefficient();
            u_bound[k][i].value <== u[k][i];
            s_fft[k].in[i] <== secret[k][i];
            u_fft[k].in[i] <== u[k][i];
            s_fft[k].in[i + 256] <== 0;
            u_fft[k].in[i + 256] <== 0;
        }
    }
    component key_product[3];
    for (var row = 0; row < 3; row++) {
        key_product[row] = GoldFFT(512, 1);
        for (var i = 0; i < 512; i++) {
            var sum = 0;
            for (var k = 0; k < 3; k++) {
                sum += matrix[row][k][i] * s_fft[k].out[i];
            }
            key_product[row].in[i] <== sum;
        }
        for (var i = 0; i < 256; i++) {
            key_product[row].out[i] - key_product[row].out[i + 256] +
                error[row][i] - public_value[row][i] ===
                key_quotient[row][i] * 3329;
        }
    }
    signal multiplication[3][512];
    component dec_product = GoldFFT(512, 1);
    for (var i = 0; i < 512; i++) {
        var sum = 0;
        for (var k = 0; k < 3; k++) {
            multiplication[k][i] <== u_fft[k].out[i] * s_fft[k].out[i];
            sum += multiplication[k][i];
        }
        dec_product.in[i] <== sum;
    }
    component dec_bound[256];
    component residue_bound[256];
    component v_bound[256];
    component lower[256];
    component upper[256];
    for (var i = 0; i < 256; i++) {
        dec_bound[i] = KyberQuotient();
        dec_bound[i].value <== dec_quotient[i];
        residue_bound[i] = KyberCoefficient();
        residue_bound[i].value <== residue[i];
        v_bound[i] = KyberCoefficient();
        v_bound[i].value <== v[i];
        v[i] - dec_product.out[i] + dec_product.out[i + 256] -
            residue[i] === dec_quotient[i] * 3329;
        lower[i] = LessThan(12);
        upper[i] = LessThan(12);
        lower[i].in[0] <== residue[i];
        lower[i].in[1] <== 833;
        upper[i].in[0] <== residue[i];
        upper[i].in[1] <== 2497;
        message_bits[i] === (1 - lower[i].out) * upper[i].out;
    }
}
