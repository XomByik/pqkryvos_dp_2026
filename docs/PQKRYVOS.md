# Protokol a väzby medzi dôkazmi

Pri implementácii sme použili základný plnoprahový protokol PQKryvos
a voliteľný režim so skrytými (`hidden`) alebo verejnými (`public`)
počtami hlasov kandidátov. Táto kapitola opisuje rovnice
realizované v našom kóde. Predlohou protokolu sú časti 2, 4 a 5
[článku autorov](https://doi.org/10.56553/popets-2026-0164).

## Hranice bezpečnostného nastavenia

Pri bezpečnostnom parametri `κ = 128` článok odporúča 512-bitový výstup
hašovacej funkcie proti kvantovému hľadaniu kolízií pomocou Groverovho
algoritmu. Preto dôkazový program nastavuje výstupy BLAKE2b pre listy aj
reťazec Fiatovho–Shamirovho transformovania na 512 bitov. Hodnotu
bezpečnostného parametra BCS ponecháva na `128`. Ide o nastavenie podľa
odporúčania článku, čo samo osebe nedokazuje formálnu 128-bitovú bezpečnosť
celej implementácie. Konfigurácia dôkazového systému používa aj voľbu
`optimistic_heuristic`, pričom jej predpoklady patria do bezpečnostného modelu.

Testovacie HTTPS spojenie povoľuje iba TLS 1.3 s ML-KEM-768 pre výmenu
kľúčov a ML-DSA-65 pre autentizáciu servera. Testovacie certifikáty
vytvárajú tieto isté algoritmy. Klient odmieta TLS spojenie, ktoré by
nevyjednalo obidve postkvantové skupiny. Táto vlastnosť bola overená
v Linuxe aj vo Windows s OpenSSL 4.1.1. Aplikačné obálky používajú ML-KEM-768 a podpisy
hlasov ML-DSA-65.

Tieto voľby pokrývajú použité hašovanie, šifrovanie a podpisy v testovacej
inštancii. Nepreukazujú postkvantovú bezpečnosť celej implementácie:
PQKryvos stojí aj na predpokladoch svojho záväzkového a dôkazového
protokolu, konfigurácii BCS a správnej implementácii všetkých väzieb.
Prototyp neprešiel nezávislým kryptografickým auditom.

Výkonnostná implementácia poľa Goldilocks nemení protokol ani jeho
parametre. Používa tú istú prvočíselnú aritmetiku a Montgomeryho
kódovanie ako predchádzajúca knižnica, iba redukciu počíta pevnou
64-bitovou aritmetikou. Zostáva preto rovnaká matematická inštancia
PQKryvos. Testy zhody aritmetiky však dokazujú iba správnosť pokrytých
prípadov, nie sú dôkazom implementačnej ekvivalencie pre všetky vstupy
ani formálnym bezpečnostným dôkazom.

## Verejné parametre a príprava volieb

Všetky záväzky počítame v polynómovom okruhu
`R_q = F_q[X]/(X^486 + X^243 + 1)`, kde
`q = 2^64 − 2^32 + 1 = 18446744069414584321`.
Prvok `F_q` je zvyšok modulo `q`. Prvok `R_q` reprezentujeme 486 takýmito
koeficientmi, od konštantného člena po koeficient pri `X^485`.
Pri násobení polynómov zredukujeme vyššie mocniny vzťahom
`X^486 = −X^243 − 1`. Nejde o redukciu `X^486 = −1`.

Rozmery záväzku sú `d = 6`, `k = 13` a sedem výstupných polynómov.
Matica záväzku má dve časti:

```text
A₁ = [A₁' | I₆],        A₁' má rozmery 6 × 7
A₂ = [A₂' | 1 | 0 … 0], A₂' má rozmery 1 × 6
A  = [A₁; A₂],          A má rozmery 7 × 13
Com(x,r) = A·r + (0,0,0,0,0,0,x)
```

`I₆` je jednotková matica: jednotky sú iba na hlavnej diagonále.
Náhodné časti matice vytvoríme rovnomerne vo `F_q` a identitné časti sú
v programe implicitné. Verejná matica sa uloží do `bdlop.json`.
Nemá tajný otvárací kľúč ani pomocnú tajnú informáciu na dokazovanie.

Pri jednom podiele má každý koeficient náhodnosti `rₖ` hodnotu
`−1`, `0` alebo `1`. Súčet troch otvorení má hranicu `±3`.
Pri najviac 1000 hlasoch má konečný súčet hranicu `±3000`.
Hranice sú vynútené obvodmi. Bez nich by rovnice nad veľkým poľom
nepredstavovali rovnaký záväzkový mechanizmus.

Setup obsahuje nový náhodný identifikátor volieb, schválené verejné
kľúče voličov, kľúče troch autorít a SHA-512 identitu každého obvodu,
jeho symbolov a natívneho dôkazového programu. Manifest podpíše
samostatná volebná autorita. Lokálny `setup.json` je východiskom dôvery:
overovateľ ho musí dostať dôveryhodným spôsobom. Podpis manifestu sám
nepreukazuje, kto schválil vložený verejný kľúč.

## Spoločný dôkaz platnosti hlasu

Volič zakóduje jednu možnosť do vektora `v` a vytvorí tri podiely
`v₀ + v₁ + v₂ = v mod q`. Všetky majú 486 zložiek. Prvé dva sú
rovnomerne náhodné, tretí zabezpečí rekonštrukciu. Ku každému vznikne
záväzok `cₖ = Com(vₖ,rₖ)` a obálka šifrujúca presne dvojicu `(vₖ,rₖ)`.

Vďaka linearite matice platí:

```text
c₀ + c₁ + c₂ = Com(v₀ + v₁ + v₂, r₀ + r₁ + r₂)
              = Com(v, r̄)
```

Obvod `ballot` dokazuje existenciu súkromných `v` a `r̄`, pre ktoré platí
uvedené otvorenie a tieto podmienky:

- Prvé tri zložky `v` sú bity a ich súčet je presne 1.
- Zvyšných 483 zložiek je nulových.
- Koeficienty `r̄` sú v rozsahu `−3` až `3`.
- Verejný identifikátor hlasu tvorí presne štyri 32-bitové časti.

Verejným vstupom je agregovaný záväzok a identifikátor hlasu.
Jednotlivé podiely sa nezverejňujú. Pri overení program sám spočíta
tri uložené záväzky a porovná celý vektor s verejnými hodnotami dôkazu.
Nemôže preto prijať platný dôkaz pre iný agregovaný záväzok.

Podpis voliča pokrýva celý balík vrátane obálok, všetkých záväzkov,
dôkazu, identít volieb a voliča. Nástenka akceptuje iba vopred schválený
verejný kľúč. Kontroluje opakovaný identifikátor voliča, hlasu aj
opätovné použitie obálky či KEM šifrového textu. Presne rovnaký opakovaný
balík je povoleným opakovaním prenosu, nie druhým hlasom.

## Otvorenie podielov a overiteľné námietky

Samotný dôkaz hlasu nehovorí, čo obsahuje každá šifrovaná obálka.
Túto väzbu zabezpečuje povinná kontrolná fáza. Každá autorita otvorí
svoje obálky, skontroluje formát a ternárnu náhodnosť a znovu vypočíta
`Com(vₖ,rₖ)`. Výsledok musí byť totožný so zverejneným `cₖ`.

Autorita nesmie vylúčiť hlas iba podpisom tvrdenia o chybe. V našej
inštancii používa dôkaz správneho dešifrovania ML-KEM-768. Jeho
aritmetická časť vychádza z K-PKE algoritmov štandardu
[FIPS 203](https://doi.org/10.6028/NIST.FIPS.203).

ML-KEM pracuje v inom okruhu než BDLOP: používa modul 3329,
polynómy stupňa menšieho než 256 a tri zložky kľúča. Verejný kľúč
určuje maticu `A` a vektor `t`. Obvod `dec_k` je zostavený pre konkrétny
kľúč autority `k` a preveruje:

```text
t = A·s + e mod 3329
z = v − u·s mod 3329
m = Compress₁(z)
```

`s` a `e` sú krátke súkromné polynómy s koeficientmi v `[-2,2]`.
Verejné `u` a `v` sa odvodia z konkrétneho KEM šifrového textu.
`z` sú súkromné zvyšky v `[0,3328]`. Celočíselné podiely pri redukcii
sú obmedzené na `[-8192,8191]`, takže rovnice nemožno obísť ľubovoľným
prvkom Goldilocks poľa. Bit `m` je 1 práve pre `z` v `[833,2496]`.

Námietka zverejní 32-bajtové `m` a dôkaz, ktorý ho viaže na tento
šifrový text a verejný kľúč. Overovateľ potom deterministicky zopakuje
ML-KEM zapuzdrenie s `m`. Musí dostať pôvodný šifrový text, čím overí
Fujisakiho–Okamotovu kontrolu, označovanú FO. Z obnoveného tajomstva
odvodí rovnaký kľúč HKDF a overí AES-GCM s pôvodným AAD.

Neplatná FO kontrola alebo GCM tag znamenajú neplatnú obálku.
Pri platnej obálke overovateľ sám porovná otvorenie so záväzkom.
Hlas vyradí iba pri preukázanej chybe. Ak otvorenie sedí, námietku
odmietne aj pri platnom podpise autority. Nie je potrebné zverejniť
celý tajný ML-KEM kľúč ani údaje ostatných autorít.

## Uzavretie spoločnej sady

Identita nástenky vznikne pomocou SHA-512 nad kanonickým záznamom volieb,
manifestu, všetkých hlasov a všetkých overených námietok. Každá autorita
podpíše ACK, teda potvrdenie tohto presného obsahu a počtu započítaných
hlasov. Nová námietka zmení identitu sady, preto sa staré ACK nedajú použiť.

Nástenku uzavrieme až po troch zhodných ACK. Vyradené záznamy
z nástenky nevymažeme. Zostávajú spolu s námietkami, aby verejný
overovateľ vedel overiť príčinu ich nezapočítania. Volič môže navyše
porovnať registračné potvrdenie s pozíciou a hashom hlasu v konečnej sade.

Ide o autentifikovanú centrálnu nástenku s konečným spoločným potvrdením.
Implementácia nedopĺňa byzantský konsenzus ani blockchain. Bezpečnostný
model predpokladá správnu prevádzku nástenky a integritu jej úložiska.
Podpísané potvrdenie umožňuje preukázať vynechanie prijatého hlasu, no
samo nezabezpečuje dostupnosť služby.

## Agregácia a dôkaz výsledku

Autorita sčíta iba otvorenia nevyradených hlasov a po uzavretí prenesie
svoj agregát do obálky ML-KEM určenej autorite 0. Podpis, AAD aj otvorený
vnútorný záznam obsahujú identitu tej istej uzavretej sady. Administratívny
klient sprostredkuje šifrované obálky a nepozná ich otvorenia.

Autorita 0 preverí každý prijatý agregát voči súčtu záväzkov jeho autority.
Potom obnoví súkromné počty `T` a celkovú náhodnosť `r`. Verejný záväzok
výsledku určíme bez dôvery v tento výpočet:

```text
C = Σ prijaté hlasy i, nevyradené námietkou: Σ autority k: cᵢ,ₖ
C = Com(T,r)
```

Obvod `result` dokazuje poslednú rovnicu, nulové doplnenie, rozsah
otváracej náhodnosti a nezáporné počty troch možností. Súčet počtov
musí byť rovný verejnému počtu započítaných hlasov. Každý víťaz musí
dosahovať maximum a každý maximálny počet musí byť označený za víťaza.
Pri nulovom počte sú všetky príznaky víťazov nulové. V režime `hidden`
(`FullResult`) ostávajú počty `T` súkromné. V režime `public`
(`FullPublicResult`) sa k verejným výstupom pripojí pole `counts[3]`
viazané na `T[0..2]`, zatiaľ čo jednotlivé hlasy ostávajú utajené.

Verejný overovateľ preverí manifest, podpisy, hlasy, námietky a ACK.
Sám obnoví `C` z tej istej sady a porovná ho s verejným vstupom dôkazu
výsledku. Náhodnosť `r` ani jednotlivé podiely do verejného záznamu
nikdy nevstupujú. Určená autorita 0 pozná celkové počty `T` v oboch
režimoch, keďže ich potrebuje pri dokazovaní.

## Presnosť obvodov a rozsah inštancie

Natívna aritmetika BDLOP používa priamu celočíselnú konvolúciu a redukciu
podľa `X^486 + X^243 + 1`. Obvod používa presnú transformáciu FFT nad
Goldilocks poľom, nie desatinné aproximácie. Dĺžka 1024 umožňuje vypočítať
celú konvolúciu bez kruhového prekrytia. Nezávislé postupy musia dať
rovnaký verejný záväzok a pred dokazovaním sa kontroluje celé R1CS.

V upstream šablóne `commitPolynomialsModPhi` sa výstup pomocnej funkcie
pripočítava k jej pôvodnému akumulátoru, hoci funkcia už tento akumulátor
obsahuje. Preto sme integračný obvod vytvorili podľa rovnice záväzku
a natívnych kontrol. Prevzatý repozitár nemeníme.

Pri maximálne 1000 hlasoch zostáva náhodnosť v pevnej hranici 3000.
Inštancia preto nepotrebuje dodatočný protokol znižovania normy
približných otvorení. Neimplementujeme všetky možné volebné funkcie
ani ľubovoľný počet autorít. Úplnosť sa vzťahuje na vyššie uvedený
trojautoritatívny protokol s presne jednou z troch volieb a zverejnením
víťazov. Jeho formálnu bezpečnosť táto funkčná validácia nedokazuje.
