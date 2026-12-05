# Terminológia a skratky

[README](../../../README.md) · [Protokol](PQKRYVOS.md)

Pojmy uvádzame v súvislosti s ich úlohou v implementácii. Podrobné
rovnice a poradie kontrol vysvetľuje kapitola o protokole.

## Hlasovanie a aritmetika

| Pojem | Význam |
| --- | --- |
| Volebná autorita | Účastník schvaľujúci parametre a oprávnenosť, pričom jej podpis povoľuje administratívne kroky |
| Sčítacia autorita, tallier | Jeden z troch serverov s vlastným podielom a kľúčmi (autorita 0 vytvára výsledok) |
| Verejná nástenka, BB | Bulletin board: spoločný záznam podpísaných hlasov, námietok a potvrdení |
| One-hot | Vektor s presne jednou jednotkou, ktorá označuje voľbu |
| Podiel | Jeden náhodne vyzerajúci vektor 486 koeficientov, ktorý samotný neobsahuje celý hlas |
| Aditívne zdieľanie | Rozdelenie hodnoty na podiely, ktoré ju obnovia svojím súčtom modulo `q` |
| Plný prah | Na obnovenie treba všetky tri autority, dve nestačia |
| Modulo | Použitie zvyšku po delení, napríklad `18 mod 17 = 1` |
| Goldilocks, `F_q` | Konečné pole s modulom `q = 2^64 − 2^32 + 1`, použité pre podiely, BDLOP a Ligero |
| Polynóm | Súčet koeficientov násobených mocninami `X` reprezentovaný usporiadaným poľom koeficientov |
| Polynómový okruh | Aritmetika polynómov s určenou redukciou (BDLOP používa `X^486 + X^243 + 1`) |
| Matica | Obdĺžnikové usporiadanie hodnôt, pri BDLOP sú hodnotami polynómy |
| Agregát | Súčet všetkých relevantných podielov alebo záväzkov |
| ACK | Podpísané potvrdenie presného obsahu nástenky a počtu započítaných hlasov |
| Námietka | Podpísaný záznam s dôkazom nesprávneho otvorenia konkrétneho hlasu |
| Skrývanie počtov | Režim `hidden`, v ktorom verejnosť pozná víťazov a celkový počet hlasov, nie však počty jednotlivých kandidátov (v režime `public` sa zverejnia aj počty) |
| Idempotencia | Opakovanie rovnakej operácie nepridá ďalší hlas ani nezmení uzavretý výsledok |

## Záväzky a dôkazy

| Pojem | Význam |
| --- | --- |
| BDLOP | Použitá mriežková schéma záväzkov s rovnicou `Com(x,r) = A·r + (0,x)` |
| Záväzok | Verejná hodnota, ktorá viaže súkromný údaj bez jeho sprístupnenia |
| Otvorenie | Pôvodná hodnota `x` a náhodnosť `r`, ktorými sa preverí konkrétny záväzok |
| Otváracia náhodnosť | Krátke polynómy potrebné na záväzok, nejde o podpisový ani šifrovací kľúč |
| Ternárna náhodnosť | Koeficienty majú iba tri možné hodnoty: `−1`, `0`, `1` |
| Matematická mriežka | Body vznikajúce celočíselnými kombináciami základných vektorov (ťažké úlohy nad mriežkami tvoria základ použitých postkvantových mechanizmov) |
| Homomorfný záväzok | Súčet záväzkov je záväzkom súčtu ich hodnôt a náhodností |
| Nulová znalosť, ZKP | Dôkaz overí výrok bez zverejnenia jeho súkromných vstupov |
| Ligero | Prevzatý dôkazový systém založený na poliach, kódovaní a hashovaní, ktorý vytvára a overuje naše tri typy dôkazov |
| R1CS | Rank-1 Constraint System: systém podmienok súčinu dvoch lineárnych kombinácií |
| Circom | Jazyk a kompilátor na opis matematických obvodov a ich prevod do R1CS |
| Vodič, signál | Jedna hodnota v obvode, kde symbol a index určujú jej miesto v podmienkach |
| Verejné vstupy a výstupy | Hodnoty, ktoré overovateľ pozná a musí presne zviazať s overovaným dôkazom |
| Súkromné vstupy dôkazu | Nezverejnené hodnoty potrebné dokazovateľovi, napríklad hlas, otvorenia alebo tajný kľúč |
| Pomocné hodnoty | Medzivýsledky, bitové rozklady a inverzie dopĺňajúce hlavné vstupy, ktoré stále podliehajú R1CS |
| Transcript | Verejný serializovaný dôkaz obsahujúci správy, dotazy a kontrolné cesty Ligero |
| GPZKP | General-purpose zero-knowledge proof: všeobecný dôkazový systém pre rôzne obvody |
| NIZK | Neinteraktívny dôkaz s nulovou znalosťou, kde overenie nevyžaduje rozhovor s dokazovateľom |
| WTNS | Binárny formát úplného priradenia vodičov Circom (volebný tok používa natívny generátor) |
| FFT | Fast Fourier Transform: tu presná transformácia v konečnom poli, používaná na násobenie polynómov |
| NTT | Number-Theoretic Transform: transformácia nad modulárnymi koeficientmi ML-KEM so serializáciou určenou štandardom |

## Šifrovanie, podpisy a prenos

| Pojem | Význam |
| --- | --- |
| ML-DSA-65 | Postkvantový digitálny podpis podľa FIPS 204, ktorý obsah podpisovanej správy neskryje |
| ML-KEM-768 | Mechanizmus zapuzdrenia spoločného tajomstva podľa FIPS 203 |
| K-PKE | Vnútorná schéma šifrovania ML-KEM, ktorej polynómové dešifrovanie vyjadruje obvod námietky |
| Zapuzdrenie a dekapsulácia | Vytvorenie a obnovenie spoločného tajomstva pomocou verejného a tajného kľúča |
| FO | Fujisakiho-Okamotova kontrola: po dešifrovaní zopakujeme šifrovanie a porovnáme ciphertext |
| HKDF-SHA-256 | Funkcia odvodzujúca aplikačný AES kľúč zo spoločného tajomstva a kontextu |
| AES-256-GCM | Šifrovanie s kontrolou integrity využívajúce 256-bitový kľúč a autentifikačný tag |
| AAD | Associated authenticated data: kontext chránený tagom, ktorý zostáva nezašifrovaný |
| Nonce | Inicializačná hodnota GCM, vytvorená nanovo pre konkrétnu obálku |
| Tag | Autentifikačná hodnota, ktorá odhalí zmenu ciphertextu alebo jeho AAD |
| SHA-512 | Hash na identitu manifestu, nástenky a záväzkov v aplikačnom kontexte |
| BLAKE2b-512 | Hash s 512-bitovým výstupom v dôkazovom systéme |
| SHAKE128 | Funkcia s rozšíriteľným výstupom, použitá na obnovu matice ML-KEM z verejného semena |
| HTTPS a TLS | Sieťový prenos s kontrolou serverového certifikátu, ktorý pri teste vynucuje TLS 1.3 s ML-KEM-768 a ML-DSA-65 |
| CA | Certifikačná autorita podpisujúca TLS certifikát (odlišná od volebnej autority) |
| Kanonický zápis | Jednoznačne určené poradie a formát bajtov, ktoré sa podpisujú alebo hashujú |
| Manifest, setup | Podpísané verejné parametre, schválené kľúče a identity artefaktov konkrétnych volieb |
| POSIX, WSL | Linuxové procesové rozhranie a prostredie Linuxu vo Windows, v ktorom program spúšťame |
| Cache | Pamäť úspešných overení, ktorá nemení matematický výrok ani kontrolu integrity artefaktov |

Postkvantový mechanizmus je navrhnutý s ohľadom na výpočtové možnosti
kvantového útočníka. Toto označenie primitív neznamená automatickú
bezpečnosť zariadenia, správy kľúčov alebo celej volebnej služby.
