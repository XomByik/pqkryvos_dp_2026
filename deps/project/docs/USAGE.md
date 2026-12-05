# Prevádzka testovacích volieb

[README](../../../README.md) · [Inštalácia](INSTALLATION.md) ·
[Protokol](PQKRYVOS.md)

Všetky pokyny a skripty v termináli sú bez diakritiky. Na interaktívnu
ukážku v Ubuntu pod WSL s výberom skrytia (`hidden`) alebo zverejnenia
(`public`) počtov hlasov možno rovno spustiť `make demo` alebo
`bash deps/project/scripts/run_demo.sh`.

Nasledujúci ručný postup vykonáme v Ubuntu vo WSL po zostavení aplikácie,
natívneho Ligero programu a podpísaní setupu. Voľby používajú tri možnosti
označené `0`, `1` a `2`. Predvolený setup vytvorí oprávnených voličov
`voter-001`, `voter-002` a `voter-003`.

## Príprava kľúčov a certifikátov

Prejdeme do pracovného priečinka a pripravíme nové voľby:

```bash
cd "$HOME/dp2026/pqkryvos_voting_system"
./build/vote-setup build/pqkryvos-artifacts 3 hidden
bash deps/project/scripts/build_protocol.sh build/pqkryvos-artifacts
./build/vote-setup finalize build/pqkryvos-artifacts
bash deps/project/scripts/generate_dev_certs.sh certs/demo-01
mkdir -p data/demo-01
```

Posledný argument pri `vote-setup` určuje, či sú počty pre jednotlivých
kandidátov po skončení volieb skryté (`hidden`, predvolené) alebo verejne
zobrazené a dokázané v výsledku (`public`). Ak už setup máme, prvé tri
príkazy neopakujeme. Generátor odmietne
prepísať existujúce parametre. Pre ďalšie voľby zvolíme nový priečinok,
napríklad `build/election-02`. Každý setup má novú kryptografickú identitu.

V priečinku setupu vzniknú verejné obvody a `setup.json`. Podpriečinok
`private` obsahuje tajné kľúče. Súbory `private/node_k/sign.sk` a
`private/node_k/kem.sk` patria iba autorite `k`. Súbor
`private/voters/voter-001.sk` patrí prvému voličovi. Kľúč
`private/authority.sk` povoľuje administratívne uzavretie volieb.
Tieto súbory nezverejňujeme spolu s verejným setupom.

Lokálna certifikačná autorita a serverový certifikát sa uložia do
`certs/demo-01`. Súbor `ca.pem` slúži klientovi na overenie servera a
`server-key.pem` je tajný TLS kľúč. Certifikát platí pre `localhost`
a `127.0.0.1`. Nejde o certifikát verejnej internetovej CA.

## Spustenie autorít

Otvoríme tri terminály Ubuntu a v každom prejdeme do projektu.
V prvom spustíme autoritu 0:

```bash
./build/vote-node build/pqkryvos-artifacts \
  build/pqkryvos-artifacts/private/node_0 0 8540 \
  certs/demo-01/server.pem certs/demo-01/server-key.pem
```

V druhom spustíme autoritu 1:

```bash
./build/vote-node build/pqkryvos-artifacts \
  build/pqkryvos-artifacts/private/node_1 1 8541 \
  certs/demo-01/server.pem certs/demo-01/server-key.pem
```

V treťom spustíme autoritu 2:

```bash
./build/vote-node build/pqkryvos-artifacts \
  build/pqkryvos-artifacts/private/node_2 2 8542 \
  certs/demo-01/server.pem certs/demo-01/server-key.pem
```

Argumenty určujú verejné artefakty, priečinok vlastných tajných kľúčov,
index autority, port a TLS súbory. Autorita 0 hostuje aj nástenku.
Procesy počúvajú iba na `127.0.0.1`. Predvolené adresy sú podpísané
v manifeste. Pri iných portoch upravíme adresy v nepodpísanom drafte
pred `finalize`, potom spustíme servery na rovnakých portoch.

Každý server ukladá `protocol-state.json.zst` do svojho súkromného
priečinka. Pri reštarte ho obnoví a odmietne stav patriaci inému setupu.
Ak súbor ešte neexistuje, načíta starší `protocol-state.json`.
Pri ručnom resete ukážky preto odstránime oba varianty stavového súboru
až po zastavení autorít.
Terminál servera ponecháme otvorený a ukončíme ho kombináciou `Ctrl+C`.

## Príprava a registrácia hlasu

Vo štvrtom termináli pripravíme hlas pre druhú možnosť:

```bash
./build/vote-client build/pqkryvos-artifacts create \
  voter-001 build/pqkryvos-artifacts/private/voters/voter-001.sk \
  1 data/demo-01/ballot-001.json
```

Príkaz vytvorí tri podiely, záväzky a obálky, jeden dôkaz platnosti
a podpis celého balíka. Pred uložením dôkaz nezávisle overí. Balík
obsahuje šifrované podiely, nie ich otvorenia. Príprava môže trvať
desiatky sekúnd, lebo ide o skutočný dôkaz nad veľkým obvodom.

Hlas následne odovzdáme nástenke:

```bash
./build/vote-client build/pqkryvos-artifacts cast \
  certs/demo-01/ca.pem data/demo-01/ballot-001.json \
  data/demo-01/receipt-001.json
```

Klient overí HTTPS certifikát a nástenka preverí podpis, oprávnenosť,
dôkaz aj duplicity. Do `receipt-001.json` uloží podpísané potvrdenie
presného balíka a jeho pozície na nástenke. Potvrdenie zatiaľ znamená
registráciu a konečné započítanie nastane po kontrole otvorení.

Pri strate odpovede zopakujeme `cast` s rovnakým súborom. Nevytvárame
nový balík príkazom `create`, pretože by mal iný identifikátor a podpis.
Iný balík toho istého voliča nástenka odmietne ako druhý hlas.

Pre uloženie hlasu, potvrdenia alebo výsledku s kompresiou použijeme
príponu `.json.zst`. Obyčajná prípona `.json` ponechá čitateľný JSON.
Klient prijíma obidve podoby. HTTPS používa kódovanie `zstd`, pričom protokol
overuje podpisy, odtlačky aj dôkazy po rozbalení pôvodných objektov.

Oprávnenosť je určená v podpísanom zozname setupu. Verejné API nemá
voľnú registráciu ľubovoľného identifikátora. Pre väčší testovací zoznam
zadáme jeho veľkosť pri príprave nových volieb. Napríklad argument `10`
vytvorí desať testovacích voličov ešte pred podpisom manifestu.

## Uzavretie a sčítanie

Po skončení hlasovania použijeme administratívny podpisový kľúč:

```bash
./build/vote-client build/pqkryvos-artifacts finish \
  certs/demo-01/ca.pem build/pqkryvos-artifacts/private/authority.sk \
  data/demo-01/result.json
```

Klient ukončí príjem hlasov, sprostredkuje kontroly troch autorít
a prípadné námietky, získa spoločné ACK a prenesie šifrované agregáty.
Autorita 0 vytvorí dôkaz výsledku. Klient celý výsledok overí a až potom
ho uloží. Administratívny kľúč neposkytuje prístup k otvoreným agregátom.

Výpis na `stdout` má podobu JSON a v termináli (`stderr`) sa zobrazí
prehľadný súhrn bez diakritiky vrátane počtu hlasov pre jednotlivých
kandidátov (v režime `public`) alebo informácie o ich skrytí (`hidden`).
Pole `winners: [0,1,0]` označuje víťazného druhého kandidáta. Pri rovnosti
sú uvedení všetci víťazi, pri nulovom počte sú všetky príznaky nulové.

Po uzavretí už nemožno pridať nový hlas. Pri prerušení môžeme `finish`
zopakovať: kontrolná fáza sa dokončí, uzavretá sada sa nemení a už
uložený výsledok sa vráti. Ak chýba autorita alebo dôkaz zlyhá, úspešný
výsledok sa nevypíše.

## Nezávislé overenie a potvrdenie voliča

Na overenie stačia verejné artefakty a výsledok. Nepotrebujeme HTTPS
spojenie ani tajné kľúče:

```bash
./build/vote-client build/pqkryvos-artifacts verify \
  data/demo-01/result.json
```

Na vytvorenie a okamžité odoslanie hlasu v jednom príkaze možno použiť aj
`create-cast <volic> <kluc> <volba> <ballot.json> <ca.pem> <receipt.json>`.

Program overí aj hlasy a námietky v nástenke, nie iba posledný dôkaz.
Pre individuálnu kontrolu pridáme potvrdenie voliča:

```bash
./build/vote-client build/pqkryvos-artifacts verify \
  data/demo-01/result.json data/demo-01/receipt-001.json
```

Výstup `receipt.included: true` znamená, že v konečnej sade je presne
potvrdený záznam na pôvodnej pozícii. `receipt.counted: true` znamená,
že nebol vyradený platnou námietkou. Ak prijatý hlas v sade chýba
alebo bol vymenený, overenie skončí chybou.

## Diagnostika

| Chyba | Príčina a postup |
| --- | --- |
| `JSON file missing` pri setup | Manifest ešte nebol vytvorený, preto dokončíme kompiláciu a `finalize` |
| `protocol artifact changed` | Obvod alebo jeho metadata nesedia s podpísaným manifestom (obnovíme pôvodné artefakty alebo vytvoríme nové voľby) |
| `native verifier identity changed` | Binárka Ligero bola znovu zostavená alebo nahradená, existujúci setup ju nepovolí |
| `voter is not eligible` | Identifikátor nepatrí do podpísaného zoznamu |
| `already cast a ballot` | Rovnaký volič odosiela iný balík, retry vykonáme pôvodným súborom |
| Chyba HTTPS | Skontrolujeme spustené servery, správnu CA, platnosť certifikátu a jeho názov (overovanie nevypíname) |
| `different ballots` alebo `stale` | Potvrdenia sa vzťahujú na inú sadu, zopakujeme koordinované `finish` |
| `native proof operation failed` | Dôkaz alebo jeho tajné vstupy neprešli kontrolou (diagnostika rozlišuje nesplnené R1CS a odmietnutie Ligero) |

Zmenu parametrov alebo aktualizáciu aplikácie robíme pred prípravou
nového setupu. Automatická migrácia pôvodných hlasov do iných záväzkov
by zmenila overovaný protokol, preto ju program nevykonáva.
