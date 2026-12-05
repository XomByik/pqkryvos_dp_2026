/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/crypto.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky (autor projektu)
 * Implementacne upravy: Codex
 *
 * Popis: Verejne C++ rozhranie podpisov ML-DSA-65, obalok ML-KEM-768,
 * HKDF-SHA-256, AES-256-GCM, TLS 1.3 a hex kodovania.
 *
 * Vyuzite zdroje:
 * - liboqs: https://github.com/open-quantum-safe/liboqs
 * - OpenSSL: https://docs.openssl.org/3.3/
 * - ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
 * - ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
 * - HKDF: https://www.rfc-editor.org/rfc/rfc5869
 *
 * Podrobnosti: docs/PQKRYVOS.md
 **********************************************************************/
#ifndef PQVOTE_CRYPTO_H
#define PQVOTE_CRYPTO_H

struct ssl_ctx_st;

#include <string>
#include <string_view>
#include <optional>

namespace crypto {

/* ========== Datove typy klucov a sifrovanej obalky ========== */

/**
 * Dvojica klucov v binarnom formate liboqs.
 *
 * Popis: Oba retazce vlastnia svoje bajty; nejde o hexadecimalny zapis.
 * Dlzky urcuje ML-DSA-65 alebo ML-KEM-768. Volajuci zodpoveda za vymazanie
 * tajneho kluca pomocou clear_secret(), ked ho uz nepotrebuje.
 */
struct KeyPair {
    std::string public_key; // Verejny kluc pre podpis alebo zapuzdrenie.
    std::string secret_key; // Tajny kluc; obsah nesmie byt zverejneny.
};

/**
 * Obalka kombinujuca ML-KEM-768 s autentifikovanym sifrovanim AES-GCM.
 *
 * Popis: Zdielane tajomstvo nie je sucastou obalky. AES kluc sa odvodzuje
 * z tajomstva a AAD pomocou HKDF-SHA-256. Vsetky cleny su binarne retazce;
 * do JSON-u sa prenasa ich hexadecimalne kodovanie.
 */
struct Envelope {
    std::string kem_ciphertext; // ML-KEM-768 zapuzdrenie, 1088 bajtov.
    std::string nonce;          // Nahodna inicializacna hodnota, 12 bajtov.
    std::string ciphertext;     // Sifrovany obsah, dlzka otvoreneho textu.
    std::string tag;            // Autentifikacny tag AES-GCM, 16 bajtov.
};

/* ========== Generovanie a pouzitie podpisovych klucov ========== */

/**
 * Generovanie dvojice podpisovych klucov ML-DSA-65.
 *
 * Popis: Vytvori novy verejny a tajny kluc cez liboqs. Nezapisuje subory.
 * @return Dvojica binarnych klucov vlastnena volajucim.
 * Vynimky: std::runtime_error pri nedostupnom algoritme alebo chybe liboqs.
 */
KeyPair generate_mldsa65();

/**
 * Generovanie dvojice klucov ML-KEM-768 pre jednu autoritu.
 *
 * Popis: Vytvori kluce na zapuzdrenie a obnovenie zdielaneho tajomstva.
 * @return Dvojica binarnych klucov; tajny kluc zostava u autority.
 * Vynimky: std::runtime_error pri nedostupnom algoritme alebo chybe liboqs.
 */
KeyPair generate_mlkem768();

/**
 * Podpis presneho bajtoveho obsahu spravy algoritmom ML-DSA-65.
 *
 * Parametre:
 * @param secret_key - Binarny tajny kluc ML-DSA-65 bez prevzatia vlastnictva.
 * @param message - Sprava vratane pripadnych nulovych bajtov.
 * @return Binarny podpis; funkcia nemeni vstupnu spravu ani kluc.
 * Vynimky: std::runtime_error pri neplatnej dlzke kluca alebo chybe podpisu.
 */
std::string sign_ml_dsa65(
    std::string_view secret_key, // Tajny kluc v surovom formate liboqs.
    std::string_view message     // Bajty podpisovanej spravy.
);

/**
 * Overenie podpisu ML-DSA-65 voci sprave a verejnemu klucu.
 *
 * Parametre:
 * @param public_key - Binarny verejny kluc ML-DSA-65.
 * @param message - Povodna sprava v rovnakom poradi bajtov.
 * @param signature - Binarny podpis v pevnej dlzke algoritmu.
 * @return true pre platny podpis; false aj pri neplatnych dlzkach vstupov
 *         alebo nedostupnom algoritme. Neoveruje opravnenost volica.
 */
bool verify_ml_dsa65(
    std::string_view public_key, // Verejny podpisovy kluc volica.
    std::string_view message,    // Sprava, ku ktorej sa podpis vztahuje.
    std::string_view signature   // Prijaty podpis bez hex kodovania.
);

/* ========== Zapuzdrenie a otvorenie sifrovanych obalok ========== */

/**
 * Vytvorenie sifrovanej obalky pre verejny kluc autority.
 *
 * Proces:
 * 1. Zapuzdri nove zdielane tajomstvo pomocou ML-KEM-768.
 * 2. Odvodi 32-bajtovy AES kluc z tajomstva a AAD pomocou HKDF-SHA-256.
 * 3. Zasifruje obsah a vytvori AES-GCM tag; docasne tajomstva vymaze.
 *
 * Parametre:
 * @param public_key - Binarny verejny kluc prijemcu ML-KEM-768.
 * @param plaintext - Otvoreny obsah, ktory sa ma preniest.
 * @param associated_data - Kontext viazany na kluc aj GCM tag.
 * @return Nova obalka s nahodnym nonce, sifrovanym obsahom a tagom.
 * Vynimky: std::runtime_error pri neplatnom kluci alebo chybe kryptografie.
 */
Envelope seal_ml_kem768(
    std::string_view public_key,     // Verejny ML-KEM kluc autority.
    std::string_view plaintext,      // Bajty otvoreneho podielu.
    std::string_view associated_data // AAD; musi sa zhodovat pri otvoreni.
);

/**
 * Otvorenie obalky a kontrola integrity AES-256-GCM.
 *
 * Popis: Obnovi tajomstvo a AES kluc; otvoreny text vrati az po overeni
 * tagu. Docasne tajomstva vymaze aj pri vynimke. Nemeni vstupnu obalku.
 *
 * Parametre:
 * @param secret_key - Binarny tajny ML-KEM-768 kluc prijemcu.
 * @param envelope - Prijata obalka s nonce dlzky 12 a tagom dlzky 16 bajtov.
 * @param associated_data - Presne rovnaky kontext ako pri sifrovani.
 * @return Overeny otvoreny obsah; jeho format overuje volajuci.
 * Vynimky: std::runtime_error pri neplatnych parametroch alebo tagu.
 */
std::string open_ml_kem768(
    std::string_view secret_key,     // Tajny kluc autority.
    const Envelope &envelope,        // Obalka v binarnom formate.
    std::string_view associated_data // Ocakavane AAD pre tuto poziadavku.
);

/**
 * Verejne otvorenie chybnej obalky pomocou preukazaneho K-PKE m.
 *
 * Proces: Deterministicky zopakuje ML-KEM.Encaps_internal s m, porovna
 * ciphertext (FO kontrola), potom obnovi HKDF a overi GCM tag.
 * @param public_key - Verejny ML-KEM-768 kluc autority.
 * @param envelope - Obalka z konkretneho zverejneneho hlasu.
 * @param associated_data - Povodny kontext obalky.
 * @param message - Presne 32 bajtov m, ktore musi zviazat dokaz R1CS.
 * @return Otvoreny text, alebo nullopt pri neplatnom FO ci GCM tagu.
 * Vynimky: Neplatne dlzky alebo chyba kryptografickej kniznice.
 * Bez overeneho dokazu dekriptovania nie je m doveryhodne.
 */
std::optional<std::string>
open_disclosed_mlkem768(std::string_view public_key,
                        const Envelope &envelope,
                        std::string_view associated_data,
                        std::string_view message);

/* ========== Subory klucov a cistenie tajnych udajov ========== */

/**
 * Nacitanie celeho binarneho suboru bez zmeny jeho bajtov.
 * @param path - Cesta k existujucemu suboru, napr. tajnemu klucu.
 * @return Obsah suboru; algoritmicku dlzku overuje volajuci.
 * Vynimky: std::runtime_error, ak subor nemozno otvorit.
 */
std::string read_binary(const std::string &path);

/**
 * Zapis binarneho kluca s volitelnym obmedzenim opravneni v Linuxe.
 *
 * Popis: Vytvori rodicovske priecinky a prepise existujuci cielovy subor.
 * Pri secret=true nastavi opravnenia 0600 po zapise. Nejde o atomicku
 * vymenu dvojice klucov ani o zaruku synchronizacie na fyzicky disk.
 *
 * Parametre:
 * @param path - Cielovy subor; existujuci obsah sa odstrani.
 * @param contents - Binarne bajty, ktore sa zapisu bez dalsieho kodovania.
 * @param secret - true pre tajny kluc; v Linuxe nastavi rezim 0600.
 * Vynimky: Chyba suboroveho systemu, zapisu alebo nastavenia opravneni.
 */
void write_binary(
    const std::string &path,   // Cesta k cielovemu suboru.
    std::string_view contents, // Binarne bajty kluca.
    bool secret = false        // Pozadovana ochrana pred inymi pouzivatelmi.
);

/**
 * Vymazanie pouzitych bajtov tajneho retazca cez OPENSSL_cleanse.
 * @param bytes - Retazec vo vlastnictve volajuceho; po volani je prazdny.
 * Popis: Vycisti aktivny obsah a zavola clear(); neuvolnuje jeho kapacitu
 * ani pripadne kopie vytvorene pred volanim tejto funkcie.
 */
void clear_secret(std::string &bytes);

/** Vynuti TLS 1.3, ML-KEM-768 key exchange a ML-DSA-65 podpis. */
void configure_post_quantum_tls(struct ssl_ctx_st *context);

/**
 * Vygeneruje lokalnu CA a serverovy certifikat ML-DSA-65 pre localhost.
 *
 * Proces:
 * 1. Vytvori korenove kluce CA (ML-DSA-65) a samopodpisany X.509 certifikat.
 * 2. Vytvori kluce servera (ML-DSA-65) a X.509 certifikat so SAN
 *    DNS:localhost, IP:127.0.0.1 podpisany klucom lokalnej CA.
 * 3. Ulozi ca.pem, ca-key.pem (0600), server.pem a server-key.pem (0600).
 *
 * @param output_dir - Cielovy priecinok (existujuce certifikaty neprepise).
 * Vynimky: std::runtime_error ak subory existuju alebo OpenSSL zlyha.
 */
void generate_dev_certs(const std::string &output_dir);

} // namespace crypto

namespace vote {
/** Kodovanie binarnych bajtov na maly hexadecimalny zapis. */
std::string hex(std::string_view bytes);

/** Prevod hexadecimalneho zapisu na binarne bajty bez straty nul. */
std::string unhex(std::string_view text);

/** Identifikator volieb alebo hlasu z kryptografickej nahodnosti. */
std::string random_id();
} // namespace vote

#endif /* PQVOTE_CRYPTO_H */
