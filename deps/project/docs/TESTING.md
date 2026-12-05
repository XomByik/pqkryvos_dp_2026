# Funkčná validácia

[README](../../../README.md) · [Implementácia](IMPLEMENTATION.md) ·
[Merania](PERFORMANCE.md)

Pri validácii sme oddelili lokálne aritmetické kontroly, skutočné dôkazy
a sieťový priebeh volieb. Testy používajú produkčné funkcie a Ligero.
Pozitívny výsledok znamená splnenie uvedených kontrol, nejde o formálny
dôkaz bezpečnosti ani test všetkých možných volebných situácií.

## Porovnanie transformácií záväzku

Pri zmene výpočtu záväzku porovnávame pôvodnú radix-2 transformáciu
so zoskupenou transformáciou. Obvod kontroluje všetkých 1024 výstupov
pri priamom aj inverznom výpočte pre tri testovacie vektory vrátane
hodnôt na hranici poľa. Test vyžaduje Circom a Node.js na spustenie
generátora pomocných hodnôt a neoveruje všetky možné vstupy ani bezpečnosť
celého protokolu.

```bash
bash deps/project/scripts/test_fft_grouped.sh
```

Parlamentný sieťový test možno spustiť aj s inou pripravenou sadou:

```bash
bash deps/project/scripts/test_parliamentary_election.sh <artefakty> <tls>
```

Prvý argument je priečinok artefaktov, druhý priečinok certifikátov.
Test potrebuje voľné porty `8540` až `8542` a vytvorí vlastné dočasné
stavy uzlov. Preverí dva hlasy, preferencie a výsledok po uzavretí.
Klient `openssl s_client` v teste vynúti TLS 1.3, skupinu ML-KEM-768
a podpis servera ML-DSA-65. Testovacia séria z 15.11.2026 prešla
s OpenSSL 3.5.9 a zaznamenala tvorbu dôkazu aj čas jeho sieťového
overenia, podrobnosti sú v [meraniach](PERFORMANCE.md).

## Aritmetika a kryptografia

```bash
ctest --test-dir build --output-on-failure
```

Štyri testy spúšťané cez CTest preverujú tieto vlastnosti:

| Program | Skutočne porovnávané hodnoty |
| --- | --- |
| `vote-tests` | Platný ML-DSA podpis a odmietnutie zmien, obálka ML-KEM/GCM s kontrolou AAD a tagu, odmietnutie `UINT64_MAX` ako aliasu krátkej zápornej náhodnosti |
| `bdlop-tests` | Modulárne sčítanie pri `q−1`, nezávisle odvodené redukcie `X^486` a `X^970`, homomorfný súčet troch otvorení pre každú voľbu |
| `bdlop-portable-tests` | Rovnaké záväzkové kontroly so zapnutou prenosnou aritmetikou bez rozšírení procesora |
| `mlkem-relation-tests` | Tri nezávislé kľúče, krátke `s,e`, zhoda skalárneho K-PKE s liboqs cez FO a GCM, odmietnutie zmeneného `m`, tagu a ciphertextu |

Samostatná zostava dôkazového programu vykonáva aj test aritmetiky
poľa Goldilocks.

## Kompatibilita Windows a Linux

V samostatných testovacích voľbách bol do podpísaného nastavenia zaradený
odtlačok linuxovej aj windowsovej zostavy dôkazového programu. Nainštalovaný
windowsový klient vytvoril hlas a odovzdal ho trom linuxovým autoritám.
Po uzavretí volieb klient overil výsledok aj potvrdenie o zahrnutí hlasu:
výsledok obsahoval jeden započítaný hlas a víťazný vektor `[0,1,0]`.

Dôkaz vytvorený vo Windows bol overený na Linuxe a dôkaz vytvorený na
Linuxe bol overený vo Windows. Samostatná skúška potvrdila prijatie oboch
podpísaných odtlačkov a odmietnutie neschváleného programu. Tieto kontroly
overujú uvedený testovací scenár, grafické ovládanie nebolo súčasťou
tejto skúšky odovzdania hlasu.

## Dôkazové a protokolové vzťahy

Po príprave podpísaného setupu spustíme:

```bash
./build/protocol-tests build/pqkryvos-artifacts build/protocol-validation
```

Test vytvorí dva skutočné hlasové dôkazy. Prvý hlas volí druhú možnosť,
druhý prvú. Z druhého vytvorí úmyselne chybný záznam: ponechá platný
podpisovaný hlasový výrok a záväzky, ale pre jednu autoritu zašifruje
iné otvorenie. Vytvorí skutočný dôkaz správneho dešifrovania, overí
námietku a vyradí tento záznam z agregácie.

Následne vytvorí dôkaz výsledku s jedným započítaným hlasom. Nezávislý
overovateľ musí dostať `accepted_count = 1`, `excluded_count = 1`
a `winners = [0,1,0]`. Osobitné výsledkové dôkazy preverujú rovnosť
počtov `[1,1,0]` a prázdne voľby s víťazmi `[0,0,0]`.

Negatívne prípady sa neposudzujú iba podľa ľubovoľnej výnimky.
Test kontroluje aj očakávaný dôvod odmietnutia:

| Zmena alebo útok | Očakávaná kontrola |
| --- | --- |
| Prázdny hlas, dve voľby, nenulové doplnenie | Nesplnenie skutočného R1CS pred Ligero |
| Zmenený podpis | ML-DSA odmietne podpis voliča |
| Zmenený agregovaný záväzok | Verejné vstupy dôkazu sa nezhodujú s obnoveným súčtom |
| Upravený Ligero transcript | Skutočný natívny overovateľ dôkaz odmietne |
| Nový identifikátor pri starom dôkaze | Nezhoda verejných vodičov identifikátora |
| Neschválený volič alebo druhý hlas | Oprávnenosť a jednoznačnosť nástenky |
| Opätovne použitá obálka | Kontrola duplicít naprieč inak platnými hlasovými dôkazmi |
| Námietka na správne otvorenie | Nemožno ju vytvoriť ako oprávnené vyradenie |
| Presunutá námietka alebo zmenené `m` | Identita cieľa a verejné vstupy dôkazu dešifrovania |
| Iní víťazi pri rovnakom dôkaze | Verejný výsledkový výrok sa nezhoduje |
| ACK inej sady | Tri autority nepotvrdili rovnaký hash nástenky |
| Chýbajúci hlas pri registračnom potvrdení | Individuálne overenie odhalí vynechanie |
| Zmenený artefakt alebo binárka po úspešnom overení | Cache sa nesmie použiť pre zmenenú konfiguráciu |

Aktuálna séria skončila výpisom `Protocol checks passed: 31`.
Počet označuje jednotlivé kontroly, nie počet hlasov alebo opakovaní
merania. Všetky tri typy dôkazov boli vytvorené a overené skutočným Ligero.

## Tri HTTPS autority

```bash
bash deps/project/scripts/test_full_protocol.sh build/pqkryvos-artifacts
```

Skript vytvorí oddelené súkromné stavy a lokálne TLS certifikáty.
Následne spustí tri autority. Prvý hlas zaregistruje dvakrát tým istým
balíkom. Druhé odoslanie musí byť opakovaním pôvodného záznamu.
Zmenený podpis, záväzok a použitý ciphertext musia skončiť HTTP 422.
Neoprávnená požiadavka na uzavretie sa takisto odmietne.

Úmyselne chybný druhý hlas sa najprv zaregistruje, pretože jeho spoločný
hlasový dôkaz je platný. Pri uzavretí autorita 1 vytvorí námietku
dešifrovania, ktorú nástenka overí. Výsledok má jedného započítaného
a jedného vyradeného voliča a víťazov `[0,1,0]`. Verejný záznam nesmie
obsahovať polia súkromných otvorení alebo otvorených agregátov.

Skript servery reštartuje z uloženého stavu. Opakované `finish` musí
vrátiť totožný výsledkový súbor a opakovaný pôvodný hlas ostane
zaregistrovaný. Vykonaná sieťová séria tieto kontroly splnila.
Aktuálny skript navyše porovná registračné potvrdenie s výsledkom a
túto kontrolu pokrýva aj samostatná séria 31 protokolových kontrol.

## Rozsah výsledkov

Skúšky pokrývajú tri možnosti, tri autority a malé testové sady.
Nevykonali sme záťažový test 1000 voličov, simuláciu výpadku napájania,
formálnu analýzu kompozície dôkazu dešifrovania ani nezávislý audit
kryptografickej implementácie. Tieto hranice odlišujeme od výsledku
funkčných skúšok, pri ktorých sa overovali konkrétne rovnice a podpisy.
