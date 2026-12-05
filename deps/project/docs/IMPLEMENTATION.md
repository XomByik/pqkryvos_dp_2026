# Implementácia protokolu

[README](../../../README.md) · [Matematické vzťahy](PQKRYVOS.md) ·
[Validácia](TESTING.md)

Pri implementácii sme oddelili aritmetiku záväzkov, kryptografické obálky,
dôkazové nástroje a sieťovú prevádzku. C++20 poskytuje typované pevné polia
pre polynómy, automatické uvoľnenie pracovných adresárov a spoločné rozhranie
pre klienta aj autority. Circom opisuje overované vzťahy a Bash spúšťa
zostavenie a reprodukovateľné experimenty.

## Štruktúra zdrojov

| Súbor alebo priečinok | Úloha |
| --- | --- |
| `deps/project/include/bdlop.h`, `deps/project/src/bdlop.cpp` | Parametre, náhodnosť, podiely a presné záväzky BDLOP |
| `deps/project/include/mlkem_relation.h`, `deps/project/src/mlkem_relation.cpp` | Skalárne polynómové vzťahy K-PKE pre dôkaz dešifrovania |
| `deps/project/include/field_transform.h`, `deps/project/src/field_transform.cpp` | Verejné konštanty presnej FFT nad Goldilocks |
| `deps/project/include/crypto.h`, `deps/project/src/crypto.cpp` | ML-DSA, ML-KEM, HKDF, AES-GCM a verejné otvorenie námietky |
| `deps/project/include/pqkryvos.h`, `deps/project/src/pqkryvos.cpp` | Formáty správ a väzby hlasov, námietok, spoločnej sady a výsledku |
| `server.cpp`, `server.h` | HTTPS server, vlastné otvorenia a sčítanie |
| `board.cpp`, `board.h` | Prijatie hlasov, potvrdenia, námietky a uzamknutie sady |
| `client.cpp`, `client.h` | Príprava hlasu, odovzdanie, uzavretie a nezávislé overenie |
| `deps/project/src/vote_types.cpp` | Binárne hex kódovanie a náhodné identifikátory |
| `deps/project/circuits/` | Vlastné obvody záväzku, hlasu, výsledku a dešifrovania |
| `deps/project/proof/protocol_setup.cpp` | Parametre, účastníci, konkrétne obvody a podpísaný manifest |
| `deps/project/proof/proof_tool.cpp`, `deps/project/proof/native_assignment.cpp` | Ligero CLI a generovanie pomocných hodnôt R1CS |
| `deps/project/proof/fast_goldilocks.hpp`, `deps/project/proof/fast_goldilocks.cpp` | Rýchle pole Goldilocks kompatibilné s reprezentáciou libff |
| `deps/project/tests/`, `deps/project/scripts/` | Funkčné kontroly, zostavenie a merania |
| `deps/pqkryvos/`, `deps/headers/` | Prevzaté PQKryvos/libiop, cpp-httplib a JSON knižnica |

Výsledky zostavenia a lokálne volebné kľúče patria do ignorovaných
priečinkov. V repozitári zostávajú zdroje a namerané údaje, nie súkromné
otvorenia alebo konkrétne volebné stavy.

## Natívne záväzky a obvody

Polynóm má 486 koeficientov `uint64_t`. Náhodnosť má trinásť takých
polynómov, ale používa centrovaný typ `int64_t`. Hodnota `−1` sa pri
prechode do poľa zapíše ako `q−1`. Šifrované otvorenia zachovávajú
náhodnosť ako malé celé čísla a verejné koeficienty používajú presné
desiatkové reťazce. Zápis chráni 64-bitové údaje pred zaokrúhlením
v nástrojoch, ktoré by JSON čísla načítali ako IEEE 754 double.

Natívny záväzok používa 128-bitové medzivýsledky. Samotné 64-bitové
sčítanie by pri hodnotách blízkych `q` pretieklo ešte pred redukciou.
Konvolúciu redukujeme z najvyššieho stupňa nadol pomocou polynómu
`X^486 + X^243 + 1`. Pri vzorkovaní odmietame hodnoty mimo poľa
a pri ternárnej náhodnosti bajt 255, aby nevzniklo štatistické skreslenie.

Circom používa tú istú rovnicu záväzku, ale polynómové súčiny počíta
presnou FFT nad Goldilocks. Nejde o výpočet s plávajúcou čiarkou.
Transformácie používajú korene jednotky odvodené z generátora 7.
Záväzky používajú dĺžku 1024 a ML-KEM vzťahy dĺžku 512.
Po transformácii sa výsledok zredukuje podľa príslušného polynómu.

Zmena spôsobu výpočtu nemení rozmer záväzku ani veľkosť náhodnosti.
Natívny a obvodový postup sú odlišné, čo umožňuje zistiť chybu jedného
z nich porovnaním rovnakého záväzku pred dokazovaním.

## Správy, podpisy a kontext

Podpísaná správa má tvar `{payload, signature}`. Obsah `payload`
serializujeme s lexikograficky zoradenými kľúčmi JSON. Podpisujeme
verziu protokolu, doménu operácie a tento presný obsah. Domény `ballot`,
`complaint`, `board`, `ack`, `aggregate`, `receipt`, `result`
a `administration` sa odlišujú, takže podpis jednej operácie nemožno
priamo použiť v inej.

Všetky záznamy obsahujú identitu volieb a hash podpísaného setupu.
Hlas obsahuje identifikátor voliča, náhodný identifikátor hlasu,
tri dvojice záväzok/obálka a jeden dôkaz. Klient kontroluje zhodu svojho
tajného podpisového kľúča so schváleným verejným kľúčom ešte pred
drahým generovaním dôkazu.

Obálka obsahuje 1088-bajtový KEM šifrový text, 12-bajtový nonce,
zašifrovaný obsah a 16-bajtový GCM tag. AAD podielu viaže voľby,
setup, voliča, hlas, prijímajúcu autoritu a SHA-512 záväzku. AAD
agregátu viaže autoritu a identitu uzavretej sady. Obsah obálok
sa kontroluje až po overení autentifikačného tagu.

## Dôkaz správneho dešifrovania

Z verejného ML-KEM kľúča obnovíme maticu cez SHAKE128 a hodnoty `t`
cez 12-bitové dekódovanie. Inverznú NTT sme realizovali nezávislým
skalárnym postupom. Z tajného kľúča obnovíme krátke `s` a dopočítame `e`.
Vzťah k verejnému kľúču musí mať koeficienty v `[-2,2]`.

Obvod dokazuje tento vzťah aj K-PKE dešifrovanie konkrétneho `u,v`
na `m`. Verejné vstupy nevytvára autorita ľubovoľne: overovateľ ich
sám obnoví z obálky a zverejneného `m`. Po Ligero overí aj FO opakovanie,
HKDF, GCM a nesúlad otvorenia so záväzkom.

Použitá verzia liboqs neposkytuje všeobecné rozhranie deterministického
zapuzdrenia. Preto sme zaviedli jeden trvalo nastavený callback náhodnosti.
Bežné operácie používajú `RAND_bytes`, iba v danom vlákne a počas
jedného FO opakovania sa spotrebuje preukázané 32-bajtové `m`.
Inicializáciu chráni `call_once`. Program kontroluje presný kontrakt
spotreby 32 bajtov a pri jeho zmene operáciu odmietne. Callback sa
počas súbežnej prevádzky globálne neprepína.

Táto konštrukcia dôkazu dešifrovania je našou integračnou voľbou.
Článok uvádza verifikovateľné dešifrovanie podľa Lyubashevského a
spoluautorov, no túto samostatnú knižnicu nepreberáme. V našej inštancii
vyjadrujeme vzťah K-PKE pomocou Ligero a nadväzujúcich verejných kontrol.
Funkčné testy potvrdzujú konzistentnosť s liboqs, ale nenahrádzajú
samostatnú formálnu analýzu bezpečnosti tejto kompozície.

## Dôkazový program a pomocné hodnoty

Circom vytvorí R1CS, teda systém podmienok tvaru
`(lineárna kombinácia) × (lineárna kombinácia) = lineárna kombinácia`.
Každý vodič má index a symbolický názov. Natívny generátor načíta
pomenované hlavné vstupy, doplní bitové rozklady a inverzie použitých
komponentov a rieši jednoznačné lineárne vzťahy pomocných vodičov.
Neodhaduje neznáme hodnoty nulou ani nehľadá ľubovoľné korene.

Pred Ligero sa skontroluje každý aktívny vodič a celé R1CS.
Nesplnená podmienka zastaví tvorbu dôkazu. Vytvorenie pomocných hodnôt
preto neznižuje rozsah overovaného výroku. Dôkaz sa následne overuje
iba s verejným vstupom. Pomocný súkromný JSON sa nepoužíva a pracovný
adresár sa po operácii odstráni aj pri výnimke.

Ligero používa 128-bitové nastavenie bezpečnosti, zapnutú nulovú znalosť
a BLAKE2b s 512-bitovým výstupom. Natívne rozhranie načíta rovnaký
obvod a rovnaké parametre pri tvorbe aj overení. Ide o prevzatú výskumnú
implementáciu, nie o implementáciu certifikovaného štandardu dôkazov.

### Natívna aritmetika poľa Goldilocks

Pôvodná generická aritmetika používala viacpresnú knižnicu GMP aj pre
operácie v poli, ktorého prvky majú 64 bitov. Nová trieda
`libff::goldilocks_Fp` ukladá rovnakú Montgomeryho reprezentáciu do dvoch
64-bitových slov. Druhé slovo je pri tomto module nulové. Násobenie
využíva 128-bitový medzivýsledok a identitu
`2^64 = 2^32 - 1 (mod q)` na dve pevné redukčné skladania.

Týmto sa nemení pole, R1CS, transcript, hash, bezpečnostné parametre,
formát verejných dôkazov ani zapnutie nulovej znalosti. Zmena sa týka
iba realizácie základných operácií poľa vo vnútri Ligero. Trieda zachováva
číselné kódovanie pôvodného typu, aby sa rovnaké dôkazy dali načítať
a overiť oboma implementáciami. Osobitná testovacia sada porovnáva
100 000 náhodných operácií s referenčnou aritmetikou a pokrýva hraničné
hodnoty, inverziu aj Montgomeryho prevody.

Ligero volá `random_element()` aj pri vytváraní nulovo-súčtových
zaslepovacích vektorov. Preto rýchle pole naďalej používa
`std::random_device` a odmietacie vzorkovanie, nie obyčajný generátor
určený na simulácie. Zmena generátora týchto hodnôt by ovplyvnila
súkromie dôkazu. Test náhodnosti kontroluje rozsah prvkov, ale samotný test
nenahrádza posúdenie kvality systémového zdroja na cieľovom operačnom
systéme.

## Stav, opakovanie a uzavretie

Autorita 0 uchováva všetky zaregistrované balíky a overené námietky.
Vyradený hlas zostáva v zázname a výpočet agregátu ho preskočí.
Všetky zápisové operácie sú pod jedným zámkom. Nový stav sa najprv
zapíše do súboru s režimom 0600, synchronizuje a atomicky premenuje.
Synchronizujeme aj nadradený adresár. Až potom sa vymení aktívny stav
v pamäti a vráti potvrdenie klientovi.

Cache uchováva iba úspešné dôkazy aktuálneho procesu. Kľúč zahŕňa
manifest, obvod, transcript a verejné vstupy. Pred použitím cache
sa znova kontroluje hash dôkazového programu a troch súborov, ktoré
daný obvod používa. Rovnaká kontrola prebehne pred aj po spustení
overovateľa. Pri načítaní setupu sa kontroluje podpis manifestu,
dôkazový program a súbor parametrov záväzku. Ostatné obvody sa
kontrolujú až vtedy, keď ich dôkazová operácia potrebuje. Tým sa pri
každom hlase nemusia znovu čítať súbory nepoužívaných obvodov.
Po reštarte sa podpisy a dôkazy z uložených verejných záznamov
znovu preveria. Cache nie je náhradou za dôveryhodné lokálne úložisko.

Presne rovnaký podpísaný balík dostane potvrdenie pôvodnej pozície
aj po uzavretí. Iný balík rovnakého voliča sa odmietne. Nová námietka
zmení hash sady a vyžaduje nové ACK. Po uzavretí musí agregát aj výsledok
patriť tej istej sade.

Matematická kapacita obvodu je 1000 hlasov. Demo navyše odmietne
nástenku nad 384 MiB. Sieťové záznamy majú limit 512 MiB a súkromný
stav 1 GiB. Vzhľadom na veľké JSON dôkazy je praktický limit nižší
než 1000 hlasov a nie je odvodený z merania záťaže tejto veľkosti.
