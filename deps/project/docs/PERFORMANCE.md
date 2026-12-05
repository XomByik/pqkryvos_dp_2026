# Výkon úplného protokolu

[README](../../../README.md) · [Validácia](TESTING.md) ·
[Namerené údaje](measurements/2026-10-14/protocol.csv)

Po rozšírení protokolu sa zmenil obsah dokazovaných výrokov. Hlasový
dôkaz teraz otvára súčet záväzkov BDLOP, námietka dokazuje správne
dešifrovanie a výsledkový dôkaz viaže víťazov na celý verejný agregát.
Časy preto nemožno priamo porovnávať s pôvodným demonštrátorom,
ktorý používal malé samostatné výroky o podieloch.

## Prostredie a metodika

Merali sme v existujúcom Ubuntu 24.10 vo WSL 2 na x86-64, s GCC 14.2.0,
optimalizovaným zostavením `Release`, Circom 2.2.3 a natívnym libiop/Ligero.
WSL malo pridelených 16 GiB RAM. Použitý procesor a podrobnosti prostredia
zaznamenáva [sprievodný súbor](measurements/2026-10-14/environment.txt).

`protocol-tests` meria čas cez monotónne hodiny okolo celej operácie.
Tvorba zahŕňa prípravu vstupov, ich kontrolu a Ligero, nie následné
samostatné verejné overenie. Verejné overenie obsahuje obnovu očakávaných
vstupov a kontrolu identity artefaktov. Kompletné overenie výsledku
používa nový objekt overovateľa bez cache predchádzajúcich hlasov.

Nasledujúca tabuľka uvádza poslednú jednu validačnú sériu z 14.10.2026.
Nie sú to mediány opakovaného benchmarku. Namerané časy závisia aj
od zaťaženia hostiteľského Windows a od veľkosti serializovaných dôkazov.

| Operácia | Čas |
| --- | ---: |
| Tvorba prvého hlasu a dôkazu | 18,25 s |
| Overenie prvého hlasu | 13,33 s |
| Tvorba druhého hlasu a dôkazu | 17,93 s |
| Tvorba námietky s dôkazom dešifrovania | 11,33 s |
| Verejné overenie námietky | 8,63 s |
| Tvorba výsledku po vyradení chybného hlasu | 35,87 s |
| Kompletné nezávislé overenie výsledku | 62,43 s |
| Tvorba výsledku pri rovnosti | 36,78 s |
| Tvorba výsledku prázdnych volieb | 31,91 s |

Veľkosť JSON hlasu bola približne 5,02 MB, námietky 3,92 MB a výsledku
s dvoma záznamami a námietkou 21,79 MB. Ide o veľkosť celého JSON záznamu,
nie o čistú binárnu veľkosť Ligero dôkazu. Čas úplného overenia zahŕňa
aj dva hlasové dôkazy a námietku, preto je dlhší než overenie posledného
výsledkového výroku.

## Sieťové uzavretie

Pri samostatnej HTTPS sérii s jedným správnym a jedným chybným hlasom
trvalo `finish` **268,65 s**. Operácia zahŕňala overenie sady, kontroly
troch autorít, novú námietku, spoločné ACK, prenos agregátov, tvorbu
výsledku a jeho klientské overenie. Tento čas neobsahuje predchádzajúcu
tvorbu a registráciu hlasov.

Nástroj GNU time zaznamenal maximálnu rezidentnú pamäť klientského
procesu 1 109 720 KiB. Ide o klientsky proces, nie o súčet pamäte troch
serverov a všetkých pomocných procesov. Surový dvojstĺpcový záznam
[https-finish.csv](measurements/2026-10-14/https-finish.csv) obsahuje
sekundy a túto hodnotu KiB.

Séria používala čistý setup pripnutý k finálnemu dôkazovému programu.
Sieťové overenie zahŕňalo aj registračné potvrdenie a reštart autorít.
Konkrétny verejne overený výsledok zaznamenáva
[public-verification.json](measurements/2026-10-14/public-verification.json),
výpis 31 kontrol [validation.txt](measurements/2026-10-14/validation.txt).

## Implementačné rozhodnutia

Pri parlamentnom hlasovaní sa odovzdanie upravilo tak, aby klient
vytvoril aj odoslal hlas v jednom procese. Výsledok overenia dôkazu
sa tak môže použiť aj pri odoslaní. Nástenka dôkaz naďalej overuje
samostatne. Pred začiatkom výpočtu klient overí dostupnosť a podpis
nástenky, takže pri nedostupnom serveri nevytvára dôkaz zbytočne.

Pri jednom porovnaní vo Windows s dvoma testovacími voličmi trvala
pôvodná príprava a registrácia spolu 84,43 s a upravený postup 68,96 s.
Ide o jednotlivé merania, nie štatistický priemer, preto výsledok závisí od
počítača a zaťaženia. Pri vypnutej nástenke skončil nový postup chybou
za 4,60 s bez vytvorenia hlasu.

### Experiment s parlamentným obvodom vo WSL

Pri samostatnom pokuse sme porovnali zostavenie Ligero s podporou
OpenMP a dvoma nastaveniami počtu vlákien klienta. V oboch prípadoch
nástenka overovala hlas so štyrmi vláknami. Pri jednom vlákne klienta
trvalo vytvorenie a registrácia 49,72 s, pri štyroch 50,16 s. Každá
hodnota predstavuje jedno meranie, nepovažujeme ju za medián.

Obvod zostavený s optimalizáciou Circom `--O1` obsahoval 188 168
obmedzení namiesto pôvodných 270 654. Experimentálna úprava generátora
pomocných hodnôt umožnila vytvoriť a lokálne overiť jeden hlas za
25,69 s. Ďalší hlas vrátane registrácie a overenia nástenkou trval
36,58 s. V oboch prípadoch išlo o štyri vlákna. Overili sme iba tieto
jednotlivé hlasy. Korektnosť všetkých možných vstupov a celý volebný
cyklus optimalizovanej varianty zatiaľ overené nie sú.

Pôvodný natívny generátor nevedel z `--O1` odvodiť vnútorné bity
z optimalizovaného `.sym`, preto sa tento starší experiment nezapojil
do vtedajšej hlavnej zostavy. Dňa 16.11.2026 sme upravili vstup obvodu:
klient teraz odovzdá výberové bity a bity identifikátora ako súkromné
vstupy. Obvod ich kontroluje ako bity, presne ich zabalí do hodnôt
záväzku a ostatné väzby hlasu zostávajú nezmenené. Tým sa odstránila
závislosť od spätného dopočítavania týchto pomocných vodičov.

Aktuálny parlamentný obvod s 150 kandidátmi pod `--O1` obsahuje 87 816
obmedzení oproti 145 991 pri `--O0`. Samostatná tvorba hlasu vo WSL
trvala 5,99 s. V úplnom teste cez TLS 1.3 s ML-KEM-768 a ML-DSA-65
prijala nástenka dva hlasy a následne prešli sčítanie preferencií,
uzavretie a nezávislé overenie výsledku.

| Vlákna | Volič 1: tvorba + prenos | Volič 2: tvorba + prenos |
| ---: | ---: | ---: |
| 4 | 9,28 s | 10,00 s* |
| 1 | 9,468 s | 10,008 s |

* Výpis so štyrmi vláknami bol zaokrúhlený na dve desatinné miesta, preto
ho nemožno zaradiť pod alebo nad hranicu 10 s. Pri jednom vlákne druhý
hlas prekročil limit o 8 ms. Tieto štyri merania sú z jedného počítača,
nie sú zárukou pre pomalší hardvér. Zrýchlenie obvodu je funkčné, ale
časový cieľ zatiaľ nie je spoľahlivo splnený.

### Zlúčenie krokov transformácie

Vo výpočte záväzku sme následne zlúčili najviac štyri po sebe idúce
kroky transformácie do jednej lineárnej kombinácie. Operácie sa naďalej
vykonávajú presne v poli Goldilocks. Hlasovací obvod zostavený bez
optimalizácie Circomu má po tejto zmene 170 302 obmedzení namiesto
270 654. Obvody dešifrovania ML-KEM používajú pôvodnú transformáciu.

Na tej istej zostave WSL sme v izolovaných voľbách odovzdali dva
parlamentné hlasy. Prvý prešiel od vytvorenia po registráciu za 34,36 s,
druhý za 34,55 s. Následne sme voľby uzavreli a nezávisle overili súčty.
Tieto dve merania nie sú štatistickým priemerom a požiadavku 5–10 s
nespĺňajú. Porovnanie výstupov pôvodnej a zmenenej transformácie na
testovacích vektoroch možno zopakovať príkazom:

```bash
bash deps/project/scripts/test_fft_grouped.sh
```

Skript pri teste používa Circom a Node.js na spustenie generátora
pomocných hodnôt. Samotný volebný klient Node.js nepotrebuje. Nové
obvody vyžadujú novú podpísanú sadu artefaktov, už pripravené voľby
sa touto úpravou automaticky nemenia.

Priama konvolúcia vo výrazoch Circom vytvárala veľké lineárne kombinácie
a neprimerane predlžovala kompiláciu. V obvode sme ju nahradili presnou
radix-2 FFT nad tým istým poľom. Päť konkrétnych obvodov sa v použitom
prostredí zostavilo bez pôvodného dlhého čakania. Samostatné presné
meranie zrýchlenia kompilácie oproti dokončenej priamej variante nemáme,
pretože pôvodný beh sme prerušili.

Vlastný natívny generátor pomocných vodičov odstránil potrebu zostavovať
rozsiahly C++ program emitovaný Circom pre konštantné matice. Každý
vypočítaný vstup stále podlieha rovnakému R1CS a skutočnému Ligero.
Použitá cache si pamätá iba predtým úspešné dôkazy rovnakej konfigurácie.
Nový hlas ani prvé nezávislé overenie nie sú časom opakovaného cache zásahu.

Veľké náklady zostávajú v dokazovaní, overovaní a serializácii JSON.
Prípadné ďalšie zrýchlenie by sa preto malo zamerať na tieto časti
a merané využitie pamäte. SQLite alebo assembler samy nenahradia
rovnice záväzkov ani znížia požadovaný rozsah dôkazov.

## Opakovanie merania a pôvodné výsledky

```bash
bash deps/project/scripts/benchmark.sh build/pqkryvos-artifacts
```

Skript vykoná protokolové skúšky a uloží `measurements.csv`, prostredie
a procesové údaje do nového priečinka v `build`. Pre viac vzoriek
zopakujeme celý príkaz a až potom vyhodnotíme rozptyl alebo medián.

### Aktuálna parlamentná séria s postkvantovým HTTPS

Dňa 15.11.2026 sme zopakovali úplný parlamentný test na tej istej
inštancii s BLAKE2b-512 pre hash listov aj reťazec Fiatovho–Shamirovho
transformovania, OpenSSL 3.5.9, TLS 1.3, ML-KEM-768 a ML-DSA-65.
Test prijal dva hlasy, uzavrel nástenku a overil výsledok vrátane
preferencií. V klientovi už nie je druhé, lokálne overenie dôkazu pred
odoslaním. Nástenka ho stále overuje pred vystavením podpísaného
registračného potvrdenia.

| Hlas | Tvorba dôkazu | Overenie a prenos | Celkom |
| --- | ---: | ---: | ---: |
| volič 001 | 13,09 s | 11,53 s | 24,62 s |
| volič 002 | 13,56 s | 11,08 s | 24,64 s |

Stĺpce uvádzajú tvorbu dôkazu, HTTPS odovzdanie vrátane overenia na
nástenke a ich súčet. Táto séria prebehla po zostavení liboqs staticky
proti rovnakému OpenSSL 3.5.9 ako aplikácia. Išlo iba o dve vzorky
z jedného behu, nie o medián ani meranie na rôznych počítačoch. Už
samotná tvorba dôkazu trvala dlhšie než limit 5–10 sekúnd a po nej
trvalo serverové overenie približne ďalších 11 sekúnd. Postkvantové
haše a dôkaz sú súčasťou meranej cesty, takže ich oslabenie by nebolo
prijateľným zrýchlením.

### Pokus s inštrukciami konkrétneho procesora

Na rovnakom Ryzen 7 5800X3D sme zostavili oddelený dôkazový program
s prepínačom `-march=native`. Dve tvorby hlasu trvali 13,04 s a 13,69 s, kým
základná zostava v predchádzajúcej sérii dosiahla 13,09 s a 13,56 s.
Tieto malé vzorky neukazujú opakovateľné zrýchlenie. Skúška navyše
merala iba tvorbu dôkazu, nie HTTPS overenie. Zostava závisí od sady
inštrukcií daného CPU, preto sa do prenosnej zostavy nepridala.

Preklad do assemblera ani samotný prepis do C by nezmenili počet
kontrolovaných podmienok ani potrebnú bezpečnostnú úroveň. Ďalšie
zmysluplné zrýchlenie preto vyžaduje zmenu výpočtu alebo dôkazového
protokolu s opätovnou analýzou, nie iba inú syntax zdrojového kódu.

Ďalší výkonový krok musí profilovať samostatne tvorbu BLAKE2b-512
transkriptu, výpočet a prenos dôkazu. Zvlášť sa má zmerať, či je možné
pripraviť dôkaz pred konečným potvrdením voľby bez zverejnenia alebo
zmeny zvolenej možnosti. Prípadné potvrdenie prijatia pred dokončením
overenia musí byť jasne označené ako čakajúce a hlas nemožno vykazovať
ako započítaný pred overením dôkazu a trvalým zápisom na nástenku.

### Optimalizácia poľa Goldilocks a parlamentného toku

Dňa 16.11.2026 sme zmerali zostavu s natívnou aritmetikou poľa
Goldilocks, systémovým `std::random_device` pre všetky náhodné prvky
poľa, OpenMP s ôsmimi vláknami a ML-DSA-65/ML-KEM-768 cez TLS 1.3.
Ide o dva po sebe nasledujúce hlasy v jednom úplnom testovacom cykle,
nie o medián viacerých behov. Údaje a presnejší opis prostredia sú v
[meracej tabuľke](measurements/2026-11-16/ballot-flow.csv) a
[prostredí](measurements/2026-11-16/environment.txt).

| Hlas | Tvorba dôkazu | HTTPS prenos a overenie autoritou | Od začiatku po prijatie |
| --- | ---: | ---: | ---: |
| volič 001 | 6,50 s | 6,80 s | 13,30 s |
| volič 002 | 6,59 s | 7,13 s | 13,73 s |

Oba hlasy autorita prijala a overila. Voľby sa následne uzavreli a
nezávislý klient overil výsledok vrátane preferencií. Úspora pri tvorbe
dôkazu je výrazná oproti predchádzajúcej natívnej zostave, ale celý
výpočet a serverové prijatie stále prekračujú hranicu 10 sekúnd.

Na rovnakom počítači sme 16.11.2026 zmerali aj priame štyri tvorby
dôkazu vo Windows pomocou pribaleného dôkazového programu: stopky namerali
9,94 s pri predvolenom počte vlákien, 9,58 s pri jednom, 9,64 s pri štyroch
a 9,73 s pri ôsmich vláknach. Surové hodnoty zaznamenáva
[Windows meranie](measurements/2026-11-16/windows-proof.csv).

### Opakovaný test odovzdania cez PQ TLS

Dňa 16.11.2026 sme v Ubuntu 24.10 pod WSL 2 zopakovali úplný
parlamentný scenár. Použili sme OpenSSL 3.5.9, TLS 1.3, skupinu
ML-KEM-768 a certifikáty podpísané ML-DSA-65. Všetky tri autority
prijali testovacie hlasy. Následné uzatvorenie volieb a nezávislé
overenie výsledku potvrdili stranu aj tri preferenčné hlasy na každom
lístku.

Pri predvolenom počte OpenMP vlákien sa tvorba hlasu pohybovala medzi
10,92 a 11,32 s a prijatie vrátane overenia dôkazu medzi 10,16 a
10,92 s. Následne sme celý scenár zopakovali s jedným vláknom. Skripty
na spustenie demo volieb a integračných testov teraz toto nastavenie
predvolia a premennou `OMP_NUM_THREADS` ho možno zmeniť.

| Hlas | Tvorba dôkazu | HTTPS prijatie a kontrola | Od začiatku po potvrdenie |
| --- | ---: | ---: | ---: |
| volič 001 | 8,88 s | 8,82 s | 17,70 s |
| volič 002 | 8,43 s | 9,38 s | 17,81 s |

Obe merané fázy sú samostatne pod 10 s, ale ich súčet túto hranicu
prekračuje. Samotný HTTPS prenos a serverová kontrola trvali 8,82–9,38 s,
kým celkový čas od začiatku prípravy po prijatie zostáva približne 18 s.
Výsledok platí pre daný počítač a konfiguráciu WSL, nie ako záruka pre
každý menej výkonný počítač.

Pri diagnostike sme zistili, že už existujúci lokálny certifikát
`test-data/parliamentary-demo/tls/server.pem` používal ECDSA, kým
transport povoľuje ML-DSA-65. Generátor certifikátov vytvára správnu
ML-DSA-65 sadu, no zámerne odmieta prepísať súbory, ktoré už existujú.
Preto sa stará testovacia sada musí vytvoriť do nového priečinka, napr.:

```bash
bash deps/project/scripts/generate_dev_certs.sh build/parliamentary-demo-pq-tls
```

Pri teste možno tento priečinok odovzdať ako druhý argument skriptu.
Certifikát treba overiť pred spustením uzlov, pričom výpis má uvádzať
`Signature Algorithm: ML-DSA-65` a `Public Key Algorithm: ML-DSA-65`.
Aktualizácia TLS certifikátu sama osebe neobnoví podpísaný volebný
setup. Ak sa zmenil dôkazový program, treba pripraviť a podpísať nový
setup podľa postupu v [testovacích údajoch](TEST_DATA.md).

### Porovnanie počtu vlákien a kontrola izolovaného klienta

Keďže predvolená linuxová ukážka používa optimalizované obvody,
16.11.2026 sme na nich zopakovali úplný test s čerstvo podpísaným
setupom a ML-DSA-65 testovacími certifikátmi. Pri štyroch OpenMP
vláknach sa hlas vytvoril za 6,59 s a 7,07 s. Autorita dôkazy
overila a vystavila potvrdenia za 6,83 s a 6,78 s. Uzavretie
parlamentných volieb aj nezávislé overenie výsledku prešli.

| Hlas | Tvorba dôkazu | HTTPS prijatie a kontrola | Od začiatku po potvrdenie |
| --- | ---: | ---: | ---: |
| volič 001 | 6,59 s | 6,83 s | 13,41 s |
| volič 002 | 7,07 s | 6,78 s | 13,85 s |

Na jednej tvorbe sme porovnali aj počty vlákien: 6,63 s pri jednom,
6,54 s pri štyroch a 6,75 s pri ôsmich. Rozdiely sú malé a ide o
jednu vzorku pre každé nastavenie. V optimalizovanej sade sú tvorba aj
serverové overenie samostatne pod 10 s a ich súčet je približne
13,4–13,9 s.

Pri ďalšej skúške sme zopakovali celý príkaz `vote-client create` s
rovnakou syntetickou voľbou a porovnali predvolené OpenMP nastavenie
s jedným vláknom. Čas zahŕňa spustenie klienta, vytvorenie dôkazu a
zápis približne 5,19 MB hlasovacieho lístka.

| Platforma a nastavenie | Vzorka 1 | Vzorka 2 |
| --- | ---: | ---: |
| Windows, predvolené | 10,53 s | — |
| Windows, jedno vlákno | 9,95 s | 10,12 s |
| Linux WSL, predvolené | 9,95 s | — |
| Linux WSL, jedno vlákno | 8,89 s | 8,43 s |

Jedno vlákno bolo rýchlejšie na oboch platformách v týchto jednotlivých
meraniach. Spúšťacie a integračné skripty preto predvolia
`OMP_NUM_THREADS=1` (možno prepísať prostredím). Nastavenie nezasahuje
do náhodnosti, záväzkov, hašov ani parametrov dôkazu.

Následne sme spustili Windows klienta s izolovanou testovacou sadou a
`PATH` obmedzenou na adresár aplikácie a systémové adresáre Windows.
Po doplnení knižnice OpenMP sa všetky tri hlasy vytvorili úspešne za
10,39 s, 10,39 s a 10,44 s. Tieto časy zahŕňajú spustenie klienta,
dôkaz aj zápis hlasovacieho lístka. Presné hodnoty prostredia sú v
[zázname Windows prostredia](measurements/2026-11-16/windows-environment.txt).

Rýchlejšia implementácia zachováva generátor `std::random_device`, preto sa
výsledky pred jeho obnovením z bezpečnostných dôvodov nezahŕňajú.
Aj pri zachovaní algoritmov sa toto meranie týka výkonu konkrétnej
testovacej zostavy. Nejde o dôkaz postkvantovej bezpečnosti ani o
nezávislú kontrolu kryptografickej implementácie.

Po zmene spôsobu kontroly súborov obvodu (overenie podpisu manifestu,
dôkazového programu a parametrov záväzku pri štarte a overenie troch
súborov práve používaného obvodu pred a po dôkaze namiesto opakovaného
hašovania všetkých 134 MB artefaktov pri každom hlase) sa na tom istom
počítači skrátilo celé odovzdanie parlamentného hlasu na 6,483 s
v Ubuntu pod WSL 2 a na 9,629 s (dve vzorky) vo Windows. Zmena nemení
obvod, verejné vstupy, transcript ani parametre Ligero.

Pozn.: Staršie prípravné merania z počiatočného zjednodušeného
demonštrátora boli z repozitára odstránené, keďže opisovali nahradený
kód a neaktuálne malé obvody.
