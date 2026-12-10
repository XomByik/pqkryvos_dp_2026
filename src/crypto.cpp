/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/crypto.cpp
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Implementacia kryptografickeho rozhrania crypto.h. Tajne
 * docasne hodnoty sa cistia aj pri vynimkach.
 *
 * Vyuzite zdroje:
 * - liboqs: https://github.com/open-quantum-safe/liboqs
 * - OpenSSL: https://docs.openssl.org/3.3/
 * - HKDF: https://www.rfc-editor.org/rfc/rfc5869
 *
 **********************************************************************/

#include "crypto.h"

#include <array>
#include <mutex>
#include <cstdlib>
#include <oqs/oqs.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <utility>
#include <cstring>
#include <limits>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
using Sig = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;
using Kem = std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)>;
using CipherCtx =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using KdfCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

/** Stav deterministickeho opakovania; kazde vlakno ma vlastnu kopiu. */
struct ReplayRandomness {
    std::string_view seed; // Verejne m pre Encaps_internal, 32 bajtov.
    std::size_t used = 0;  // Spotrebovane bajty pocas jedneho encaps.
    bool valid = true;     // false pri zmene kontraktu RNG v liboqs.
};
thread_local ReplayRandomness *replay = nullptr;

/**
 * Jediny trvalo instalovany zdroj liboqs, bez prepinania pocas prevadzky.
 * Bez lokalneho replay pouziva kryptograficky RAND_bytes z OpenSSL.
 */
void protocol_randombytes(std::uint8_t *output, std::size_t length) {
    if (replay) {
        if (replay->used == 0 && length == 32) {
            std::memcpy(output, replay->seed.data(), length);
            replay->used = length;
            return;
        }
        replay->valid = false;
    }
    if (length > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        RAND_bytes(output, static_cast<int>(length)) != 1)
        std::abort(); // Kontrakt callbacku liboqs nema chybovy vystup.
}

/** Inicializacia pred prvym pouzitim OQS, synchronizovana call_once. */
void initialize_randomness() {
    static std::once_flag initialized;
    std::call_once(initialized, [] {
        OQS_randombytes_custom_algorithm(protocol_randombytes);
    });
}
/**
 * Vlastnictvo tajneho obsahu.
 *
 * Popis: RAII retazec prepise tajne bajty aj pri odchode cez vynimku.
 */
struct Secret {
    std::string bytes; // Tajne bajty vlastnene tymto objektom.
    explicit Secret(size_t size) : bytes(size, '\0') {
    }
    explicit Secret(std::string value) : bytes(std::move(value)) {
    }
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;
    Secret(Secret &&other) noexcept : bytes(std::move(other.bytes)) {
    }
    ~Secret() {
        if (!bytes.empty())
            OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};
/**
 * Kontrola vysledku kryptografickej operacie.
 *
 * Popis: Prevedie neuspech na vynimku s dodanou spravou.
 *
 * Parametre:
 * @param ok - Vysledok kontroly.
 * @param message - Popis zlyhania.
 *
 * Vynimky: std::runtime_error, ak ok je false.
 */
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}

/**
 * Odvodenie AES kluca pomocou HKDF-SHA-256.
 *
 * Popis: Pouzije prazdnu sol a AAD ako informaciu kontextu. RAII objekt
 * vymaze 32-bajtovy kluc pri zruseni aj pri chybe.
 *
 * Proces:
 * 1. Inicializuje HKDF a SHA-256.
 * 2. Nastavi tajomstvo, sol a kontext.
 * 3. Odvodi a skontroluje pozadovanu dlzku kluca.
 *
 * Parametre:
 * @param shared - Tajomstvo z ML-KEM-768.
 * @param aad - Kontext tejto obalky.
 *
 * Navratova hodnota:
 * @return Tajny 32-bajtovy kluc vlastneny navratovym objektom.
 *
 * Vynimky: std::runtime_error pri neuspesnom volani OpenSSL.
 */
Secret derive_key(std::string_view shared, std::string_view aad) {
    KdfCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    Secret key(32);
    require(ctx && EVP_PKEY_derive_init(ctx.get()) > 0 &&
                EVP_PKEY_CTX_hkdf_mode(
                    ctx.get(), EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND) > 0 &&
                EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0 &&
                EVP_PKEY_CTX_set1_hkdf_salt(
                    ctx.get(), reinterpret_cast<const unsigned char *>(""),
                    0) > 0 &&
                EVP_PKEY_CTX_set1_hkdf_key(
                    ctx.get(),
                    reinterpret_cast<const unsigned char *>(shared.data()),
                    static_cast<int>(shared.size())) > 0 &&
                EVP_PKEY_CTX_add1_hkdf_info(
                    ctx.get(),
                    reinterpret_cast<const unsigned char *>(aad.data()),
                    static_cast<int>(aad.size())) > 0,
            "HKDF initialization failed");
    size_t len = key.bytes.size();
    require(EVP_PKEY_derive(ctx.get(),
                            reinterpret_cast<unsigned char *>(key.bytes.data()),
                            &len) > 0 &&
                len == key.bytes.size(),
            "HKDF key derivation failed");
    return key;
}

/**
 * Autentifikovane sifrovanie AES-256-GCM.
 *
 * Popis: Vytvori nahodny 12-bajtovy nonce a 16-bajtovy tag. AAD sa
 * nesifruje, ale je zahrnute do kontroly integrity.
 *
 * Proces:
 * 1. Vygeneruje nonce a inicializuje GCM.
 * 2. Spracuje AAD a otvoreny text.
 * 3. Dokonci sifrovanie a vyberie tag.
 *
 * Parametre:
 * @param key - AES kluc dlzky 32 bajtov.
 * @param aad - Pridruzene udaje.
 * @param plain - Otvoreny obsah.
 * @param nonce - Vystupny nahodny nonce.
 * @param tag - Vystupny autentifikacny tag.
 *
 * Navratova hodnota:
 * @return Binarne sifrovany obsah.
 *
 * Vynimky: Chyba OpenSSL alebo nahodnosti.
 */
std::string aes_encrypt(std::string_view key,
                        std::string_view aad,
                        std::string_view plain,
                        std::string &nonce,
                        std::string &tag) {
    nonce.assign(12, '\0');
    require(RAND_bytes(reinterpret_cast<unsigned char *>(nonce.data()),
                       static_cast<int>(nonce.size())) == 1,
            "nonce generation failed");
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(ctx &&
                EVP_EncryptInit_ex(
                    ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) ==
                    1 &&
                EVP_CIPHER_CTX_ctrl(ctx.get(),
                                    EVP_CTRL_GCM_SET_IVLEN,
                                    static_cast<int>(nonce.size()),
                                    nullptr) == 1 &&
                EVP_EncryptInit_ex(
                    ctx.get(),
                    nullptr,
                    nullptr,
                    reinterpret_cast<const unsigned char *>(key.data()),
                    reinterpret_cast<const unsigned char *>(nonce.data())) == 1,
            "AES-GCM initialization failed");
    int n = 0;
    if (!aad.empty())
        require(EVP_EncryptUpdate(
                    ctx.get(),
                    nullptr,
                    &n,
                    reinterpret_cast<const unsigned char *>(aad.data()),
                    static_cast<int>(aad.size())) == 1,
                "AES-GCM AAD failed");
    std::string cipher(plain.size() + 16, '\0');
    int written = 0;
    if (!plain.empty())
        require(EVP_EncryptUpdate(
                    ctx.get(),
                    reinterpret_cast<unsigned char *>(cipher.data()),
                    &written,
                    reinterpret_cast<const unsigned char *>(plain.data()),
                    static_cast<int>(plain.size())) == 1,
                "AES-GCM encryption failed");
    // Otvoreny text sa vrati az po uspesnom overeni GCM tagu.
    int final_len = 0;
    require(EVP_EncryptFinal_ex(
                ctx.get(),
                reinterpret_cast<unsigned char *>(cipher.data()) + written,
                &final_len) == 1,
            "AES-GCM finalization failed");
    cipher.resize(static_cast<size_t>(written + final_len));
    tag.assign(16, '\0');
    require(EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_GET_TAG,
                                static_cast<int>(tag.size()),
                                tag.data()) == 1,
            "AES-GCM tag retrieval failed");
    return cipher;
}

/**
 * Otvorenie AES-GCM obsahu po kontrole tagu.
 *
 * Popis: Otvoreny text vrati iba po uspesnej finalizacii. Zmeneny obsah
 * alebo AAD vedie k odmietnutiu; neoveruje format obsahu.
 *
 * Parametre:
 * @param key - Odvodeny 32-bajtovy AES kluc.
 * @param aad - Ocakavane AAD.
 * @param env - Obalka s 12-bajtovym nonce a 16-bajtovym tagom.
 *
 * Navratova hodnota:
 * @return Overeny otvoreny text.
 *
 * Vynimky: Neplatne parametre alebo tag.
 */
std::string aes_decrypt(std::string_view key,
                        std::string_view aad,
                        const crypto::Envelope &env) {
    require(env.nonce.size() == 12 && env.tag.size() == 16,
            "invalid AES-GCM parameters");
    CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(
        ctx &&
            EVP_DecryptInit_ex(
                ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(env.nonce.size()),
                                nullptr) == 1 &&
            EVP_DecryptInit_ex(
                ctx.get(),
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char *>(key.data()),
                reinterpret_cast<const unsigned char *>(env.nonce.data())) == 1,
        "AES-GCM initialization failed");
    int n = 0;
    if (!aad.empty())
        require(EVP_DecryptUpdate(
                    ctx.get(),
                    nullptr,
                    &n,
                    reinterpret_cast<const unsigned char *>(aad.data()),
                    static_cast<int>(aad.size())) == 1,
                "AES-GCM AAD failed");
    std::string plain(env.ciphertext.size() + 16, '\0');
    int written = 0;
    if (!env.ciphertext.empty())
        require(
            EVP_DecryptUpdate(
                ctx.get(),
                reinterpret_cast<unsigned char *>(plain.data()),
                &written,
                reinterpret_cast<const unsigned char *>(env.ciphertext.data()),
                static_cast<int>(env.ciphertext.size())) == 1,
            "AES-GCM decryption failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(),
                                EVP_CTRL_GCM_SET_TAG,
                                static_cast<int>(env.tag.size()),
                                const_cast<char *>(env.tag.data())) == 1,
            "AES-GCM tag setup failed");
    // Otvoreny text sa vrati az po uspesnom overeni GCM tagu.
    int final_len = 0;
    require(EVP_DecryptFinal_ex(
                ctx.get(),
                reinterpret_cast<unsigned char *>(plain.data()) + written,
                &final_len) == 1,
            "ciphertext authentication failed");
    plain.resize(static_cast<size_t>(written + final_len));
    return plain;
}
} // namespace

namespace crypto {

/**
 * Generovanie klucov ML-DSA-65.
 *
 * Popis: Nacita parametrizaciu liboqs a vytvori binarnu dvojicu klucov.
 *
 * Navratova hodnota:
 * @return Verejny a tajny podpisovy kluc.
 */
namespace {
OQS_SIG *mldsa65_handle() {
    thread_local Sig sig(OQS_SIG_new(OQS_SIG_alg_ml_dsa_65), OQS_SIG_free);
    require(static_cast<bool>(sig), "liboqs was built without ML-DSA-65");
    return sig.get();
}

OQS_KEM *mlkem768_handle() {
    thread_local Kem kem(OQS_KEM_new(OQS_KEM_alg_ml_kem_768), OQS_KEM_free);
    require(static_cast<bool>(kem), "liboqs was built without ML-KEM-768");
    return kem.get();
}
} // namespace

KeyPair generate_mldsa65() {
    initialize_randomness();
    OQS_SIG *sig = mldsa65_handle();
    KeyPair out{std::string(sig->length_public_key, '\0'),
                std::string(sig->length_secret_key, '\0')};
    require(OQS_SIG_keypair(sig,
                            reinterpret_cast<uint8_t *>(out.public_key.data()),
                            reinterpret_cast<uint8_t *>(
                                out.secret_key.data())) == OQS_SUCCESS,
            "ML-DSA-65 key generation failed");
    return out;
}
/**
 * Generovanie klucov ML-KEM-768.
 *
 * Popis: Vytvori kluce na zapuzdrenie a obnovenie zdielaneho tajomstva.
 *
 * Navratova hodnota:
 * @return Verejny a tajny kluc prijemcu.
 */
KeyPair generate_mlkem768() {
    initialize_randomness();
    OQS_KEM *kem = mlkem768_handle();
    KeyPair out{std::string(kem->length_public_key, '\0'),
                std::string(kem->length_secret_key, '\0')};
    require(OQS_KEM_keypair(kem,
                            reinterpret_cast<uint8_t *>(out.public_key.data()),
                            reinterpret_cast<uint8_t *>(
                                out.secret_key.data())) == OQS_SUCCESS,
            "ML-KEM-768 key generation failed");
    return out;
}
/**
 * Podpis spravy algoritmom ML-DSA-65.
 *
 * Popis: Kontroluje dlzku tajneho kluca a podpisuje presne dodane bajty.
 *
 * Proces:
 * 1. Overi dostupnost algoritmu a dlzku binarneho tajneho kluca.
 * 2. Vyhradi maximalny priestor podpisu podla liboqs.
 * 3. Podpise presne bajty spravy a skrati vystup na skutocnu dlzku.
 *
 * Parametre:
 * @param sk - Binarny tajny kluc.
 * @param message - Sprava urcena na podpis.
 *
 * Navratova hodnota:
 * @return Binarny podpis bez hexadecimalneho kodovania.
 */
std::string sign_ml_dsa65(std::string_view sk, std::string_view message) {
    initialize_randomness();
    OQS_SIG *sig = mldsa65_handle();
    require(sk.size() == sig->length_secret_key,
            "invalid ML-DSA-65 secret key");
    std::string signature(sig->length_signature, '\0');
    size_t len = 0;
    require(OQS_SIG_sign(sig,
                         reinterpret_cast<uint8_t *>(signature.data()),
                         &len,
                         reinterpret_cast<const uint8_t *>(message.data()),
                         message.size(),
                         reinterpret_cast<const uint8_t *>(sk.data())) ==
                OQS_SUCCESS,
            "ML-DSA-65 signing failed");
    signature.resize(len);
    return signature;
}
/**
 * Overenie podpisu ML-DSA-65.
 *
 * Popis: Overi dlzky a platnost podpisu; neoveruje totoznost volica.
 *
 * Proces:
 * 1. Overi algoritmus a dlzky verejneho kluca aj podpisu.
 * 2. Overi podpis nad presnymi bajtmi ocakavanej spravy.
 * 3. Vrati false pri neplatnom podpise aj nespravnych dlzkach.
 *
 * Parametre:
 * @param pk - Binarny verejny kluc.
 * @param message - Ocakavana sprava.
 * @param signature - Prijaty binarny podpis.
 *
 * Navratova hodnota:
 * @return true iba pri platnom podpise.
 */
bool verify_ml_dsa65(std::string_view pk,
                     std::string_view message,
                     std::string_view signature) {
    initialize_randomness();
    OQS_SIG *sig = mldsa65_handle();
    return pk.size() == sig->length_public_key &&
           signature.size() == sig->length_signature &&
           OQS_SIG_verify(sig,
                          reinterpret_cast<const uint8_t *>(message.data()),
                          message.size(),
                          reinterpret_cast<const uint8_t *>(signature.data()),
                          signature.size(),
                          reinterpret_cast<const uint8_t *>(pk.data())) ==
               OQS_SUCCESS;
}
/**
 * Priprava ML-KEM a AES-GCM obalky.
 *
 * Popis: Spaja zapuzdrenie, HKDF a autentifikovane sifrovanie. Docasne
 * tajomstva vlastni RAII objekt a cisti ich aj pri vynimke.
 *
 * Proces:
 * 1. Nacita ML-KEM parametrizaciu a overi dlzku verejneho kluca.
 * 2. Zapuzdri nove zdielane tajomstvo a vytvori KEM sifrovy text.
 * 3. HKDF odvodi AES kluc s kontextom konkretnej obalky.
 * 4. AES-GCM zasifruje obsah a vytvori nonce a autentifikacny tag.
 * 5. Vrati iba prenosove udaje; docasne tajomstva vymaze cez RAII.
 *
 * Parametre:
 * @param pk - Verejny kluc autority.
 * @param plaintext - Otvoreny obsah.
 * @param aad - Kontext obalky.
 *
 * Navratova hodnota:
 * @return Obalka bez zdielaneho tajomstva.
 */
Envelope seal_ml_kem768(std::string_view pk,
                        std::string_view plaintext,
                        std::string_view aad) {
    initialize_randomness();
    OQS_KEM *kem = mlkem768_handle();
    require(pk.size() == kem->length_public_key,
            "invalid ML-KEM-768 public key");
    Envelope env;
    env.kem_ciphertext.resize(kem->length_ciphertext);
    Secret shared(kem->length_shared_secret);
    require(OQS_KEM_encaps(
                kem,
                reinterpret_cast<uint8_t *>(env.kem_ciphertext.data()),
                reinterpret_cast<uint8_t *>(shared.bytes.data()),
                reinterpret_cast<const uint8_t *>(pk.data())) == OQS_SUCCESS,
            "ML-KEM-768 encapsulation failed");
    Secret key = derive_key(shared.bytes, aad);
    env.ciphertext = aes_encrypt(key.bytes, aad, plaintext, env.nonce, env.tag);
    return env;
}
/**
 * Obnovenie tajomstva a otvorenie obalky.
 *
 * Popis: Kontroluje dlzky ML-KEM parametrov a AES-GCM tag; vracia iba
 * overene bajty. Format JSON overuje volajuci.
 *
 * Proces:
 * 1. Overi dlzky tajneho kluca a KEM sifroveho textu.
 * 2. Dekapsulaciou obnovi tajomstvo a HKDF odvodi rovnaky AES kluc.
 * 3. AES-GCM overi tag aj kontext; pri nezhode obsah nevrati.
 * 4. Vrati overene bajty; kontrolu ich JSON formatu robi volajuci.
 *
 * Parametre:
 * @param sk - Tajny kluc autority.
 * @param env - Prijata obalka.
 * @param aad - Kontext zhodny s kontextom pri sifrovani.
 *
 * Navratova hodnota:
 * @return Overeny otvoreny obsah.
 */
std::string
open_ml_kem768(std::string_view sk, const Envelope &env, std::string_view aad) {
    initialize_randomness();
    OQS_KEM *kem = mlkem768_handle();
    require(sk.size() == kem->length_secret_key &&
                env.kem_ciphertext.size() == kem->length_ciphertext,
            "invalid ML-KEM-768 envelope");
    Secret shared(kem->length_shared_secret);
    require(OQS_KEM_decaps(
                kem,
                reinterpret_cast<uint8_t *>(shared.bytes.data()),
                reinterpret_cast<const uint8_t *>(env.kem_ciphertext.data()),
                reinterpret_cast<const uint8_t *>(sk.data())) == OQS_SUCCESS,
            "ML-KEM-768 decapsulation failed");
    Secret key = derive_key(shared.bytes, aad);
    return aes_decrypt(key.bytes, aad, env);
}

std::optional<std::string> open_disclosed_mlkem768(std::string_view pk,
                                                   const Envelope &env,
                                                   std::string_view aad,
                                                   std::string_view message) {
    initialize_randomness();
    OQS_KEM *kem = mlkem768_handle();
    require(pk.size() == kem->length_public_key && message.size() == 32,
            "invalid ML-KEM public decryption parameters");
    require(env.kem_ciphertext.size() == kem->length_ciphertext,
            "invalid ML-KEM ciphertext length");
    require(replay == nullptr, "nested deterministic ML-KEM encapsulation");
    std::string ciphertext(kem->length_ciphertext, '\0');
    Secret shared(kem->length_shared_secret);
    ReplayRandomness state{message};
    replay = &state;
    const auto result =
        OQS_KEM_encaps(kem,
                       reinterpret_cast<std::uint8_t *>(ciphertext.data()),
                       reinterpret_cast<std::uint8_t *>(shared.bytes.data()),
                       reinterpret_cast<const std::uint8_t *>(pk.data()));
    replay = nullptr;
    require(result == OQS_SUCCESS && state.valid && state.used == 32,
            "liboqs deterministic encapsulation contract changed");
    // Neplatny FO ciphertext znamena Dec = bottom, nie otvoreny text.
    if (ciphertext != env.kem_ciphertext)
        return std::nullopt;
    Secret key = derive_key(shared.bytes, aad);
    try {
        return aes_decrypt(key.bytes, aad, env);
    } catch (const std::runtime_error &error) {
        if (std::string_view(error.what()) ==
            "ciphertext authentication failed")
            return std::nullopt;
        throw;
    }
}
/**
 * Nacitanie binarneho suboru kluca.
 *
 * Popis: Nacita subor bez textovej konverzie; dlzku overuje volajuci.
 *
 * Parametre:
 * @param path - Cesta k suboru.
 *
 * Navratova hodnota:
 * @return Obsah suboru vo vlastnictve volajuceho.
 */
std::string read_binary(const std::string &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
        throw std::runtime_error("cannot read key file: " + path);
    const auto size = in.tellg();
    if (size >= 0) {
        std::string out(static_cast<std::size_t>(size), '\0');
        in.seekg(0, std::ios::beg);
        if (size > 0 && !in.read(out.data(), size))
            throw std::runtime_error("cannot read key file: " + path);
        return out;
    }
    in.clear();
    in.seekg(0, std::ios::beg);
    std::string out;
    char buffer[65536];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0)
        out.append(buffer, static_cast<std::size_t>(in.gcount()));
    return out;
}
/**
 * Zapis kluca a ochrana tajneho suboru.
 *
 * Popis: Vytvori rodicovske priecinky, prepise subor a pri tajnom kluci
 * nastavi v Linuxe opravnenia 0600 po zapise.
 *
 * Parametre:
 * @param path - Cielovy subor.
 * @param contents - Binarne bajty kluca.
 * @param secret - true pre obmedzenie opravneni v Linuxe.
 */
void write_binary(const std::string &path,
                  std::string_view contents,
                  bool secret) {
    const auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty())
        std::filesystem::create_directories(parent);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out || !out.write(contents.data(),
                           static_cast<std::streamsize>(contents.size())))
        throw std::runtime_error("cannot write key file: " + path);
    out.close();
#ifndef _WIN32
    if (secret && chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0)
        throw std::runtime_error("cannot restrict private-key permissions");
#else
    (void)secret;
#endif
}
/**
 * Vymazanie pouzitej casti tajneho retazca.
 *
 * Popis: OPENSSL_cleanse prepise aktivne bajty; clear odstrani ich
 * logicku dlzku. Pripadne dalsie kopie tym nevymaze.
 *
 * Parametre:
 * @param bytes - Retazec, ktory ma byt po volani prazdny.
 */
void clear_secret(std::string &bytes) {
    if (!bytes.empty())
        OPENSSL_cleanse(bytes.data(), bytes.size());
    bytes.clear();
}

void configure_post_quantum_tls(struct ssl_ctx_st *context) {
    auto *ssl_context = context;
    if (!ssl_context ||
        SSL_CTX_set_min_proto_version(ssl_context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ssl_context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ssl_context, "MLKEM768") != 1 ||
        SSL_CTX_set1_sigalgs_list(ssl_context, "mldsa65") != 1)
        throw std::runtime_error("post-quantum TLS 1.3 is unavailable");
}

namespace {
using EvpKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using X509NamePtr = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using ExtPtr =
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;

/** Serializuje BIO pamatovy buffer do std::string. */
std::string bio_to_string(BIO *bio) {
    char *data = nullptr;
    const long length = BIO_get_mem_data(bio, &data);
    if (length <= 0 || !data)
        throw std::runtime_error("OpenSSL PEM serialization failed");
    return std::string(data, static_cast<std::size_t>(length));
}

/** Prida X.509 v3 rozsirenie do certifikatu. */
void add_x509_ext(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    ExtPtr ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
    require(ext != nullptr, "cannot create X.509 extension");
    require(X509_add_ext(cert, ext.get(), -1) == 1,
            "cannot attach X.509 extension");
}

/** Vygeneruje kluc ML-DSA-65 cez OpenSSL 3.5 EVP rozhranie. */
EvpKeyPtr generate_mldsa65_evp() {
    EvpKeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"),
                  EVP_PKEY_free);
    require(key != nullptr, "OpenSSL ML-DSA-65 keygen failed");
    return key;
}

/** Ulozi sukromny kluc PEM s pravami 0600. */
void write_pem_key(const std::filesystem::path &path, EVP_PKEY *key) {
    BioPtr bio(BIO_new(BIO_s_mem()), BIO_free);
    require(bio != nullptr, "BIO allocation failed");
    require(PEM_write_bio_PrivateKey(
                bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "PEM private key encoding failed");
    auto pem = bio_to_string(bio.get());
    write_binary(path.string(), pem, true);
    clear_secret(pem);
}

/** Ulozi verejny X.509 certifikat PEM. */
void write_pem_cert(const std::filesystem::path &path, X509 *cert) {
    BioPtr bio(BIO_new(BIO_s_mem()), BIO_free);
    require(bio != nullptr, "BIO allocation failed");
    require(PEM_write_bio_X509(bio.get(), cert) == 1,
            "PEM certificate encoding failed");
    write_binary(path.string(), bio_to_string(bio.get()), false);
}
} // namespace

void generate_dev_certs(const std::string &output_dir) {
    const std::filesystem::path out(output_dir);
    std::filesystem::create_directories(out);
    for (const auto *name :
         {"ca-key.pem", "ca.pem", "server-key.pem", "server.pem"}) {
        if (std::filesystem::exists(out / name))
            throw std::runtime_error(
                "certificate files already exist in " + output_dir);
    }

    auto ca_key = generate_mldsa65_evp();
    X509Ptr ca_cert(X509_new(), X509_free);
    require(ca_cert != nullptr, "X509 allocation failed");
    require(X509_set_version(ca_cert.get(), 2) == 1, "X509 version failed");
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert.get()), 1);
    X509_gmtime_adj(X509_get_notBefore(ca_cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(ca_cert.get()), 3650L * 86400L);
    require(X509_set_pubkey(ca_cert.get(), ca_key.get()) == 1,
            "CA pubkey failed");
    X509NamePtr ca_name(X509_NAME_new(), X509_NAME_free);
    require(ca_name != nullptr, "CA X509_NAME allocation failed");
    require(X509_NAME_add_entry_by_txt(
                ca_name.get(),
                "CN",
                MBSTRING_ASC,
                reinterpret_cast<const unsigned char *>(
                    "PQVote Local Development CA"),
                -1,
                -1,
                0) == 1,
            "CA subject CN failed");
    require(X509_set_subject_name(ca_cert.get(), ca_name.get()) == 1,
            "CA subject failed");
    require(X509_set_issuer_name(ca_cert.get(), ca_name.get()) == 1,
            "CA issuer failed");
    add_x509_ext(ca_cert.get(),
                 ca_cert.get(),
                 NID_basic_constraints,
                 "critical,CA:TRUE");
    add_x509_ext(ca_cert.get(),
                 ca_cert.get(),
                 NID_key_usage,
                 "critical,keyCertSign,cRLSign");
    require(X509_sign(ca_cert.get(), ca_key.get(), nullptr) > 0,
            "CA self-signature failed");

    auto srv_key = generate_mldsa65_evp();
    X509Ptr srv_cert(X509_new(), X509_free);
    require(srv_cert != nullptr, "server X509 allocation failed");
    require(X509_set_version(srv_cert.get(), 2) == 1,
            "server X509 version failed");
    ASN1_INTEGER_set(X509_get_serialNumber(srv_cert.get()), 2);
    X509_gmtime_adj(X509_get_notBefore(srv_cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(srv_cert.get()), 397L * 86400L);
    require(X509_set_pubkey(srv_cert.get(), srv_key.get()) == 1,
            "server pubkey failed");
    X509NamePtr srv_name(X509_NAME_new(), X509_NAME_free);
    require(srv_name != nullptr, "server X509_NAME allocation failed");
    require(X509_NAME_add_entry_by_txt(
                srv_name.get(),
                "CN",
                MBSTRING_ASC,
                reinterpret_cast<const unsigned char *>("localhost"),
                -1,
                -1,
                0) == 1,
            "server subject CN failed");
    require(X509_set_subject_name(srv_cert.get(), srv_name.get()) == 1,
            "server subject failed");
    require(X509_set_issuer_name(srv_cert.get(), ca_name.get()) == 1,
            "server issuer failed");
    add_x509_ext(srv_cert.get(),
                 ca_cert.get(),
                 NID_basic_constraints,
                 "critical,CA:FALSE");
    add_x509_ext(srv_cert.get(),
                 ca_cert.get(),
                 NID_key_usage,
                 "critical,digitalSignature");
    add_x509_ext(
        srv_cert.get(), ca_cert.get(), NID_ext_key_usage, "serverAuth");
    add_x509_ext(srv_cert.get(),
                 ca_cert.get(),
                 NID_subject_alt_name,
                 "DNS:localhost,IP:127.0.0.1");
    require(X509_sign(srv_cert.get(), ca_key.get(), nullptr) > 0,
            "server certificate signature failed");

    write_pem_key(out / "ca-key.pem", ca_key.get());
    write_pem_cert(out / "ca.pem", ca_cert.get());
    write_pem_key(out / "server-key.pem", srv_key.get());
    write_pem_cert(out / "server.pem", srv_cert.get());
}
} // namespace crypto

namespace vote {
std::string hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out(bytes.size() * 2, '\0');
    for (size_t i = 0; i < bytes.size(); ++i) {
        const auto b = static_cast<unsigned char>(bytes[i]);
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 15];
    }
    return out;
}

std::string unhex(std::string_view text) {
    if (text.size() % 2)
        throw std::runtime_error("invalid hex value");
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::string out(text.size() / 2, '\0');
    for (size_t i = 0; i < out.size(); ++i) {
        const auto hi = digit(text[2 * i]), lo = digit(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            throw std::runtime_error("invalid hex value");
        out[i] = static_cast<char>((hi << 4) | lo);
    }
    return out;
}

std::string random_id() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("random ballot id generation failed");
    return hex({reinterpret_cast<const char *>(bytes.data()), bytes.size()});
}
} // namespace vote
