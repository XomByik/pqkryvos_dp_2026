# Testovací volebný systém PQKryvos

V praktickej časti diplomovej práce sme implementovali volebný protokol
PQKryvos pre tri možnosti a tri volebné autority. Volič odovzdá jeden
podpísaný hlas na spoločnú nástenku. Hlas obsahuje tri záväzky, tri
šifrované podiely a jeden dôkaz platnosti ich súčtu. Po uzavretí
hlasovania autority overia svoje podiely, preukážu prípadné chyby
a potvrdia rovnakú sadu hlasov. Určená autorita následne vytvorí dôkaz
výsledku. Podľa nastavenia volieb sa výsledný záznam obmedzí iba na víťazov
a celkový počet hlasov (`hidden`), alebo overene zverejní aj presné počty pre
každého kandidáta (`public`) bez odhalenia jednotlivých hlasov.

Implementácia pokrýva prípravu volieb, oprávnenosť voličov, hlasovanie,
záväzky BDLOP, overiteľné námietky, agregáciu a verejné overenie výsledku.
Ide o konkrétnu inštanciu protokolu z
[článku PQKryvos](https://doi.org/10.56553/popets-2026-0164), nie o certifikovaný
systém na organizovanie skutočných volieb. Pôvodnú implementáciu Ligero sme prevzali z [repozitára autorov](https://github.com/HicolasNuber/pqkryvos), pričom klient, servery, záväzky a integračné obvody sú súčasťou tohto projektu.

[Inštalácia](deps/project/docs/INSTALLATION.md) · [Prevádzka](deps/project/docs/USAGE.md) ·
[Protokol a dôkazové väzby](deps/project/docs/PQKRYVOS.md) ·
[Implementácia](deps/project/docs/IMPLEMENTATION.md) · [Testovanie](deps/project/docs/TESTING.md) ·
[Merania](deps/project/docs/PERFORMANCE.md) · [Terminológia](deps/project/docs/GLOSSARY.md)


## Účastníci a architektúra

Program `vote-client` pripravuje hlas, odovzdáva ho a overuje výsledok.
Program `vote-node` spustíme trikrát, raz pre každú autoritu. Autorita 0
zároveň hostuje verejnú nástenku a vytvára konečný dôkaz. Toto spojenie rolí
znižuje počet procesov v lokálnej ukážke. Každá autorita používa vlastný
podpisový kľúč a vlastný kľúč na dešifrovanie podielov.

Volebná autorita schvaľuje parametre a zoznam oprávnených voličov.
Jej administratívny podpis je oddelený od podpisov troch sčítacích autorít.
Pomocný program `vote-setup` vytvorí testovacie kľúče všetkých účastníkov.
V reálnom nasadení by každý účastník spravoval vlastné tajné kľúče.
Spoločný generátor a jeden počítač slúžia na reprodukovateľný experiment.

Nasledujúca schéma znázorňuje prenos verejných záznamov a súkromných
agregátov. Podiely hlasu sa na nástenke nachádzajú iba v zašifrovanej forme.

![Architektúra a tok údajov protokolu PQKryvos](deps/project/docs/architecture.svg)

Podrobné rovnice záväzkov a väzby medzi dôkazmi sú vysvetlené v
[kapitole o protokole](deps/project/docs/PQKRYVOS.md).

## Reprezentácia hlasu

Hlas zapíšeme ako vektor, teda usporiadaný zoznam čísel. Pre tri možnosti
používame *one-hot* reprezentáciu: na mieste vybranej možnosti je jednotka
a na ostatných miestach sú nuly.

| Argument `create` | Zvolená možnosť | Začiatok vektora |
| --- | --- | --- |
| `0` | Prvá | `[1, 0, 0]` |
| `1` | Druhá | `[0, 1, 0]` |
| `2` | Tretia | `[0, 0, 1]` |

Vektor doplníme nulami na 486 koeficientov podľa parametrizácie záväzku.
Dôkaz vyžaduje presne jednu jednotku. Prázdny hlas, dve vybrané možnosti
ani nenulové doplnenie nie sú platnými hlasmi tejto inštancie.

Volič vytvorí tri podiely `v₀`, `v₁` a `v₂`, ktorých súčet obnoví pôvodný
hlas. Počítame modulo `q = 18446744069414584321`, čiže po každej operácii
použijeme zvyšok po delení týmto číslom. Na názornom príklade s modulom 17
môže jedna zložka hlasu vzniknúť ako `7 + 5 + 6 = 18`, a teda
`18 mod 17 = 1`. Modul 17 používame iba na vysvetlenie, program používa `q`.

Prvé dva podiely sú rovnomerne náhodné a tretí dopočítame. Ani dva podiely
nestačia na obnovenie hlasu. Na sčítanie sú preto potrebné všetky tri
autority. Pri nedostupnosti jednej z nich sa výsledok nevytvorí.

## Záväzky a dôkazy

Záväzok je verejný údaj, ku ktorému sa účastník kryptograficky zaviaže.
Jeho otvorenie tvorí pôvodná hodnota a otváracia náhodnosť. Náhodnosť
bráni zisťovaniu hlasu skúšaním troch možných volieb. Vlastnosť viazania
záväzku bráni dodatočne predložiť inú hodnotu s platným malým otvorením.
Používame záväzky BDLOP s rovnakým polynómovým okruhom a rozmermi ako
v článku.

Ku každému podielu vznikne záväzok `cₖ = Com(vₖ,rₖ)`. Súčet záväzkov je
záväzkom súčtu podielov. Táto homomorfná vlastnosť umožňuje spojiť jednotlivé
hlasy s konečným výsledkom bez zverejnenia otvorení.

Dôkaz s nulovou znalosťou overuje konkrétny matematický výrok bez
sprístupnenia jeho tajných vstupov. Používame skutočné dôkazy Ligero,
nie simulované príznaky platnosti. Tri typy dôkazov majú odlišnú úlohu:

| Dôkaz | Verejne overovaný vzťah | Súkromné údaje |
| --- | --- | --- |
| Platnosť hlasu | Súčet troch záväzkov sa otvorí na jeden platný hlas | Hlas a súčet otváracej náhodnosti |
| Správne dešifrovanie | Daný ML-KEM šifrový text sa dešifruje na preukázanú hodnotu | Krátke polynómy tajného kľúča a pomocné hodnoty |
| Správnosť výsledku | Agregovaný záväzok prijatých hlasov sa otvorí na počty s uvedenými víťazmi (v režime `public` aj s presnými počtami) | Počty (v režime `hidden`) a agregovaná otváracia náhodnosť |

V námietke sa odhalí hodnota potrebná na verejnú kontrolu konkrétnej
chybnej obálky. Tajný kľúč autority sa nepublikuje. Nástenka vyradí hlas
až po overení dôkazu a skutočnej neplatnosti jeho otvorenia.

## Priebeh volieb

1. Vytvoríme parametre, kľúče, zoznam oprávnených voličov a zvolíme režim
   výsledku (`hidden` pre skrytie počtov alebo `public` pre presné počty
   kandidátov). Zostavíme päť obvodov a podpíšeme nemenný manifest.
2. Volič pripraví podpísaný balík so záväzkami, obálkami a dôkazom hlasu.
   Nástenka preverí oprávnenosť, podpis, dôkaz a duplicity.
3. Administratívnym podpisom ukončíme prijímanie hlasov. Každá autorita
   otvorí iba svoje podiely. Chybné otvorenie doloží verejnou námietkou.
4. Všetky autority podpíšu potvrdenie rovnakého obsahu nástenky.
   Ich agregáty sa prenesú v obálkach ML-KEM, adresovaných autorite 0.
5. Autorita 0 obnoví súčty, porovná ich so záväzkami a vytvorí dôkaz
   výsledku. Verejný záznam obsahuje víťazov, dôkazy a uzavretú nástenku.

Pri rovnosti najvyšších počtov sú víťazmi všetky zhodné možnosti. Voľby
bez započítaného hlasu majú zoznam víťazov `[0, 0, 0]`. Vždy je verejný
počet započítaných a vyradených hlasov. V režime `hidden` sú počty pre
jednotlivých kandidátov skryté pred verejnosťou, v režime `public` sú
overene zverejnené v poli `counts` bez ohrozenia tajnosti jednotlivých
hlasov. Určená autorita 0 počty pri vytváraní dôkazu pozná v oboch režimoch.

## Kryptografické mechanizmy

ML-DSA-65 podpisuje hlas, manifest, nástenku, potvrdenia a výsledok.
Verejné podpisové kľúče sú pripnuté v manifeste. Samotný platný podpis nepreukazuje volebné právo, program ho prijme len pre vopred schválený identifikátor voliča.

ML-KEM-768 vytvorí zdieľané tajomstvo medzi odosielateľom a príjemcom.
Z neho HKDF-SHA-256 odvodí kľúč AES-256-GCM, ktorým zašifrujeme podiel
alebo agregát. GCM súčasne kontroluje integritu a pridružený kontext
AAD. Kontext obsahuje voľby, hlas, voliča, príjemcu a záväzok, takže obálku
nemožno bez odhalenia chyby presunúť na iný záznam.

ML-KEM a ML-DSA sú algoritmy štandardov
[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) a
[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204). BDLOP a Ligero sú
výskumné mechanizmy použitých prác. Použitie štandardných algoritmov
neznamená certifikáciu celého programu.

HTTPS chráni sieťový prenos prostredníctvom TLS 1.3 s výmenou kľúčov
ML-KEM-768 a podpisom servera ML-DSA-65 a klient overuje certifikát aj
názov servera. Dlhodobú ochranu podielov a agregátov zabezpečujú aj
aplikačné obálky ML-KEM, nezávisle od TLS. Konkrétne bezpečnostné
predpoklady a zistený rozdiel v nastavení dĺžky hashov Ligero opisujeme
v [hraniciach protokolu](deps/project/docs/PQKRYVOS.md).

## Štruktúra zdrojov

V koreňovom priečinku je dvojica zdrojových súborov pre každú časť
systému. Klient používa `client.cpp` a `client.h`, server `server.cpp` a
`server.h` a nástenka `board.cpp` a `board.h`. Spoločná implementácia
protokolu, obvody Circom, pomocné nástroje a testy sú v `deps/project/`.
Zdrojové kódy knižníc sú v `deps/pqkryvos/` a `deps/headers/`.

## Zostavenie a prvé spustenie

Po príprave závislostí podľa [inštalácie](deps/project/docs/INSTALLATION.md) zostavíme
aplikáciu a natívny dôkazový program:

```bash
make test

./build/vote-setup build/pqkryvos-artifacts 3 hidden
bash deps/project/scripts/build_protocol.sh build/pqkryvos-artifacts
./build/vote-setup finalize build/pqkryvos-artifacts
```

Nový setup nesmie prepísať existujúce voľby. Po podpísaní manifestu už
nemeníme obvody ani dôkazový program. Nové parametre alebo nová binárka
vyžadujú nový setup. Kompletný postup spustenia troch serverov,
odovzdania hlasu a overenia výsledku je v [prevádzkovom návode](deps/project/docs/USAGE.md).
Docker, Python ani Node.js sa na tento tok nepoužívajú.

V Linuxe aj vo Windows zostavíme príkazové nástroje cez spoločný
`Makefile`. Spustíme `make` a potom `make test`. Ak máme vo Windows
GNU Make pod názvom `mingw32-make`, použijeme tento názov príkazu.
V Linuxe a WSL spustíme interaktívnu terminálovú ukážku (výber režimu
`hidden` alebo `public` a voľby kandidátov bez diakritiky) príkazom
`make demo`, prípadne neinteraktívne cez `TALLY_MODE=public make demo`.

## Hranice experimentálnej implementácie

Bezpečnostný model predpokladá dôveryhodnú prípravu parametrov, správnu
distribúciu kľúčov, integritu lokálneho úložiska a autentifikovanú nástenku.
Tri podpisy potvrdzujú spoločnú sadu pri uzavretí, no nástenka nie je
distribuovaný byzantský konsenzus. Volič môže svoje podpísané potvrdenie
porovnať s konečným výsledkom a odhaliť vynechanie zaregistrovaného hlasu.

Identifikátor voliča je verejný, rovnako ako v základnom protokole článku.
Súkromná je jeho voľba, nie účasť. Nie sú implementované vlastnosti
odolnosti voči nátlaku, hlasovanie z kompromitovaného zariadenia,
zmena odovzdaného hlasu ani sčítanie pri chýbajúcej autorite.

Obvody povoľujú najviac 1000 hlasov. Lokálne demo má navyše bajtové limity
na nástenku a sieťové záznamy, preto limit počtu nie je tvrdením o
otestovanej kapacite 1000 voličov. Rozsah skúšok a aktuálne namerané
náklady sú uvedené v [testovaní](deps/project/docs/TESTING.md) a [meraniach](deps/project/docs/PERFORMANCE.md).
Funkčné skúšky nenahrádzajú nezávislý kryptografický audit ani bezpečnostný
dôkaz tejto konkrétnej implementácie.
