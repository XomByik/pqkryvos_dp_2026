/************************************************************************
 * Nazov projektu: Testovaci volebny system PQKryvos
 * ----------------------------------------------------------------------
 * Subor: src/pqkryvos.h
 * Verzia: 0.2.0
 * Datum: 14.10.2026
 * Autor: Kamil Berecky
 *
 * Popis: Spravy uplneho protokolu a vazby na konkretne dokazy R1CS.
 * Vyuzite zdroje:
 * - PQKryvos: https://doi.org/10.56553/popets-2026-0164
 **********************************************************************/
#ifndef PQVOTE_PQKRYVOS_H
#define PQVOTE_PQKRYVOS_H
#include "bdlop.h"
#include "crypto.h"
#include "json.hpp"
#include <condition_variable>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pqkryvos {
using Json = nlohmann::json; // Kanonicky objekt: kluce zoradene lexikograficky.
using Path = std::filesystem::path; // Cesta v lokalnom suborovom systeme.

/** Sukromne otvaranie jedneho podielu alebo suctu, nikdy verejny vstup. */
struct Opening {
    bdlop::Polynomial message{};    // Podiel vo F_q^486, kanonicke koeficienty.
    bdlop::Randomness randomness{}; // Centrovane nahodnosti 13x486.
};

/**
 * Nacitanie JSON s explicitnym limitom, bez akceptovania prazdneho suboru.
 * @param path - Zdrojovy subor.
 * @param limit - Najvacsi pocet bajtov; predvolene 64 MiB.
 * Pripona .zst povoli jeden ramec zstd; limit plati aj po rozbaleni.
 * @return Parsovany objekt alebo vynimka pri neplatnom subore.
 */
Json read_json(const Path &path, std::size_t limit = 64 * 1024 * 1024);

/**
 * Atomicky zapis cez novy docasny subor a premenovanie v jednom adresari.
 * @param path - Cielovy subor; pripona .zst zapne kompresiu JSON.
 * @param value - Obsah; zapis je vzdy 0600, teda vhodny aj pre tajne udaje.
 * Vynimky: Chyba zapisu, fsync alebo premenovania.
 */
void write_json(const Path &path, const Json &value);

/** SHA-512 obsahu ako 128 malych hex znakov, na identitu transcriptu. */
std::string digest(std::string_view bytes);

/**
 * ML-DSA podpis kanonickeho objektu s pevnou domenou protokolu.
 * @param value - Objekt urceny na podpis; nemoze obsahovat plavajuce cisla.
 * @param secret_key - Binarna ML-DSA-65 dk.
 * @param domain - Samostatna domena, napr. ballot, board alebo aggregate.
 * @return Objekt {payload, signature}, podpis pokryva obe kontextove casti.
 */
Json sign_object(const Json &value,
                 std::string_view secret_key,
                 std::string_view domain);

/**
 * Overenie podpisu nad objektom z nedoveryhodneho zdroja.
 * @param record - Presny objekt {payload, signature}.
 * @param public_key - Doveryhodny binarny ML-DSA-65 pk zo setupu.
 * @param domain - Ocakavana domena podpisu.
 * @return Kopia overeneho payload; neplatnost vyvola vynimku.
 */
const Json &verify_object(const Json &record,
                          std::string_view public_key,
                          std::string_view domain);

/**
 * Prevod otvarania do JSON a spat; kazdy koeficient sa presne validuje.
 * @param bound - Maximalna absolutna nahodnost, 1 alebo 1000 pre podiel.
 * @return Vlastneny objekt alebo Opening; ziadna z hodnot nie je verejna.
 */
Json encode_opening(const Opening &opening);
Opening decode_opening(const Json &value, std::int64_t bound);

/** Kanonicky verejny zavazok 7x486, decimalne retazce bez znamienka. */
Json encode_commitment(const bdlop::Commitment &value);
bdlop::Commitment decode_commitment(const Json &value);

/**
 * Prevod binarnej ML-KEM/GCM obalky na kanonicke hex polia a spat.
 * Dlzky KEM, nonce a tagu su pevne; obsah ma limit 1 MiB.
 */
Json encode_envelope(const crypto::Envelope &value);
crypto::Envelope decode_envelope(const Json &value);

/**
 * Kontext obalky viaze volby, volica, hlas, autoritu a presny zavazok.
 * @param ballot - Verejny payload podpisaneho hlasu.
 * @param node - Index prijemcu 0..2.
 * @return Jednoznacne AAD s hashom zavazku, bez tajnych podielov.
 */
std::string ballot_aad(const Json &ballot, std::size_t node);

/**
 * Overovatel s doveryhodnym lokalnym manifestom a pripnutymi artefaktmi.
 * Konstruktor kontroluje overovatel a parametre zavazku. Dokazova operacia
 * kontroluje pouzite subory a overovatel pred spustenim aj po skonceni.
 */
class Protocol {
public:
    Path directory;     // Lokalny priecinok verejnych parametrov.
    Path proof_program; // Nativny Ligero program s overenym SHA-512.
    Json setup;         // Payload manifestu, doverovany cez lokalny setup.json.
    std::string setup_hash;    // Identita celeho podpisaneho manifestu.
    bdlop::Key commitment_key; // Verejna matica, presne q=Goldilocks.

    /** Nacita podpisany setup a skontroluje overovatel a kluc zavazkov. */
    explicit Protocol(const Path &artifacts);
    ~Protocol();
    Protocol(const Protocol &) = delete;
    Protocol &operator=(const Protocol &) = delete;
    /** Pocet kandidatov ulozeny v podpisanom manifeste (2..486). */
    std::size_t choice_count() const;
    /** Overenie vsetkych suborov oproti podpisanemu manifestu setupu. */
    void check_artifacts() const;
    /** Verejny podpisovy alebo sifrovaci kluc autority 0..2. */
    std::string node_key(std::size_t node, const std::string &kind) const;

    /**
     * Realny Ligero dokaz z presne pomenovanych sukromnych vstupov.
     * @param circuit - ballot, result alebo dec_0 az dec_2.
     * @param inputs - Flat mapa main.signal[index] -> decimalny retazec.
     * @return {proof, public_inputs}; sukromne docasne subory sa vymazu.
     */
    Json prove(const std::string &circuit, const Json &inputs) const;

    /**
     * Realne overenie Ligero s kontrolou kazdeho verejneho vodica.
     * @param expected - Flat mapa iba ocakavanych verejnych signalov.
     * Nezhoda vstupov alebo odmietnuty dokaz vyvola vynimku.
     */
    void verify(const std::string &circuit,
                const Json &proof_record,
                const Json &expected);

    /**
     * Vytvori tri podiely, tri obalky a jeden dokaz ich spolocneho hlasu.
     *
     * Proces:
     * 1. Overi opravnenost a zhodu podpisoveho kluca s manifestom.
     * 2. Vytvori rovnomerne podiely a nezavislu ternarnu nahodnost.
     * 3. Vypocita c_k a zasifruje presne (v_k,r_k) pre kazdeho prijemcu.
     * 4. Spocita zavazky a sukromne otvorenia; pripravi pomenovane vstupy.
     * 5. Vytvori realny Ligero dokaz pre Com(v,sum r_k) a podpis balika.
     * @param voter - Identifikator z nemenneho zoznamu opravnenych volicov.
     * @param secret_key - Zodpovedajuci podpisovy kluc volica.
     * @param choice - Index jednej z troch moznosti.
     * @return Verejny podpisany hlas, bez otvorenych podielov.
     */
    Json make_ballot(const std::string &voter,
                     std::string_view secret_key,
                     std::size_t choice) const;

    /**
     * Podpis, opravnenost, format a dokaz voci suctu troch zavazkov.
     * @param record - Nedoverovany podpisany verejny hlas.
     * @return Overeny payload; nezapisuje ho do nastenky.
     * Proces: Skontroluje volby a volica, overi podpis, spocita tri c_k,
     * presne porovna verejne vodice a pouzije Ligero overovatel.
     * Duplicity a fazu volieb kontroluje nastenka, nie tato funkcia.
     */
    const Json &verify_ballot(const Json &record);

    /**
     * Vytvori podpisanu namietku s dokazom K-PKE.Decrypt pre chybny podiel.
     * Vola sa iba pri zlyhani otvorenia alebo nezhode Com(x,r) s c_k.
     * Proces:
     * 1. Z verejneho kluca obnovi A,t a sukromne s,e z dk autority.
     * 2. Z ciphertextu vypocita u,v,z a m podla K-PKE.Decrypt.
     * 3. Verejnym FO/GCM postupom potvrdi, ze otvorenie je skutocne chybne.
     * 4. Dokaze vztah s tymto pk a ciphertextom, podpise ciel a transcript.
     * @param ballot_record - Presny zverejneny hlas vratane podpisu volica.
     * @param node - Index autority, ktora overuje svoje otvorenie, 0..2.
     * @param kem_secret - Tajny ML-KEM kluc danej autority.
     * @param signing_secret - Tajny podpisovy kluc danej autority.
     * @return Podpisana namietka; neobsahuje dk ani polynomy s,e.
     */
    Json make_complaint(const Json &ballot_record,
                        std::size_t node,
                        std::string_view kem_secret,
                        std::string_view signing_secret) const;

    /**
     * Verejne overi dokaz dekriptovania a skutocnu neplatnost podielu.
     * @param record - Podpisana namietka jednej autority.
     * @param ballot_record - Presny cielovy hlas z tej istej nastenky.
     * Proces: Overi podpis a hash ciela, obnovi verejne u,v,m, overi
     * Ligero, FO aj GCM a skontroluje nezhodu otvorenia so zavazkom.
     * Vynimky: Falosna namietka, zmeneny ciel, neplatny dokaz ci format.
     */
    void verify_complaint(const Json &record, const Json &ballot_record);

    /**
     * Overi cely obsah nastenky a vrati mnozinu opravnenych vyradeni.
     * Kontroluje duplicity volicov, hlasov a ciphertextov napriec hlasmi.
     * Podpis nastenky sa overuje pri vstupe do API mimo tejto funkcie.
     */
    std::set<std::string> verify_board(const Json &board);

    struct SealedBoard {
        const Json &board;
        std::set<std::string> excluded;
        std::string board_hash;
    };

    /** Overi podpis nastenky a obsah, uzavrety stav aj tri rovnake ACK. */
    SealedBoard verify_sealed_board(const Json &signed_board);

    /**
     * Dokaz vysledku musi otvorit presne agregat nevyradenych zavazkov.
     * @param signed_board - Uzavreta nastenka s troma zhodnymi ACK.
     * @param total - Sukromne celkove pocty a otvaracia nahodnost.
     * @param signing_secret - ML-DSA kluc urcenej autority 0.
     * Proces: Overi celu sadu, obnovi C, porovna Com(T,r), urci vsetky
     * maxima a vytvori Ligero dokaz s T,r iba v sukromnych vstupoch.
     * @return Podpisany verejny vysledok vratane nastenky, bez T,r.
     */
    Json make_result(const Json &signed_board,
                     const Opening &total,
                     std::string_view signing_secret);

    /**
     * Nezavisle overenie setupu, hlasov, namietok, ACK a vysledku.
     * @param record - Verejny vysledok, ktory moze byt uplne nedoveryhodny.
     * Proces: Overi podpis autority 0, celu nastenku a rovnake ACK,
     * samostatne obnovi C a zviaze ho s poctom a vitazmi v dokaze.
     * @return Strucne overene pocty, vitazi a identita uzavretej sady.
     * Vynimky: Neplatnost lubovolnej podpisovej alebo dokazovej vazby.
     */
    Json verify_result(const Json &record);
    /**
     * Individualna kontrola predosleho potvrdenia vo verejnom vysledku.
     * @param receipt - Potvrdenie BB o registracii presneho hlasu.
     * @param result - Verejny vysledok vratane uzavretej nastenky.
     * @return included a counted; counted=false iba pri platnej namietke.
     * Vynimky: Potvrdeny hlas chyba, bol vymeneny alebo presunuty.
     */
    Json verify_receipt(const Json &receipt, const Json &result);

private:
    struct CircuitArtifacts {
        Path constraints;
        Path log;
        Path sym;
    };
    struct SealedCircuit {
        int fd_constraints{-1};
        int fd_log{-1};
        int fd_sym{-1};
        CircuitArtifacts paths;
    };

    /**
     * Opatovne overenie overovatela a suborov jedneho dokazoveho obvodu.
     * @param circuit - ballot, result alebo dec_0 az dec_2.
     */
    void check_circuit_artifacts(const std::string &circuit) const;
    /** Vrati overene (na Linuxe zapečatené v memfd) cesty k suborom obvodu. */
    CircuitArtifacts ensure_circuit_artifacts(const std::string &circuit) const;
    /** Zoradi ocakavane verejne signaly podla cachovanej .sym mapy obvodu. */
    Json public_values_for(const std::string &circuit,
                           const Json &expected) const;
    /** Overi jednu polozku manifestu a odmietne nebezpecne nazvy suborov. */
    void check_named_artifact(const std::string &name) const;
    /** Overi odtlacok nativneho overovatela zapisany v podpisanom setupe. */
    void check_proof_program() const;

    mutable std::mutex cache_mutex;
    mutable std::condition_variable cache_cv;
    std::set<std::string> verified;  // Uspesne dokazy v aktualnom kontexte.
    std::set<std::string> verifying; // Prave overovane identity dokazov.
    std::map<std::string, std::set<std::string>> verified_boards;
    mutable std::map<std::string, std::vector<std::string>> public_signal_cache;
    mutable std::map<std::string, SealedCircuit> sealed_circuits;
    mutable bool proof_program_checked{false};
};

/** Identita obsahu nastenky: volby, setup, vsetky hlasy a namietky. */
std::string board_digest(const Json &board);
/** Sucet vsetkych nevyradenych zavazkov; node=-1 znamena vsetky uzly. */
bdlop::Commitment aggregate_commitment(const Json &board,
                                       const std::set<std::string> &excluded,
                                       int node = -1);
/** Scitanie sukromnych otvarani modulo q, nahodnost zostava centrovana. */
void accumulate(Opening &target, const Opening &value);
} // namespace pqkryvos
#endif
