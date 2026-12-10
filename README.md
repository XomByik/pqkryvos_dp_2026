# Testovací volebný systém založený na protokole PQKryvos

Samostatná C++20 a Circom implementácia postkvantového elektronického volebného protokolu **PQKryvos**, vytvorená v rámci diplomovej práce na FEI TUKE (*Princípy a algoritmy anonymného online hlasovania*).

Aplikácia sa po preklade zostaví do jediného spustiteľného súboru (`build/pqkryvos` v systéme Linux, prípadne `pqkryvos.exe` v systéme Windows) s vnorenými pomocnými nástrojmi a obvodmi.

### Hlavné vlastnosti
- **Postkvantová bezpečnosť:** aditívne zdieľanie tajomstva v plnoprahovom modeli **(3 z 3)**, mriežkové záväzky **BDLOP** nad 64-bitovým poľom **Goldilocks**, šifrované obálky **ML-KEM-768** + **AES-256-GCM**, podpisy **ML-DSA-65**, dôkazy **Ligero** (R1CS / Circom 2.2.3) a postkvantové **TLS 1.3** (`MLKEM768` + `mldsa65`).
- **Voliteľný počet kandidátov:** pri príprave volieb možno interaktívne zvoliť **2 až 486 kandidátov** a zadať ich mená.
- **Dva režimy výsledku:** `hidden` (verejne potvrdí iba víťazov a počty prijatých/vyradených hlasov) alebo `public` (verejne potvrdí aj presné počty hlasov jednotlivých kandidátov bez odhalenia voľby jednotlivcov).

---

## 1. Ako systém funguje

```mermaid
flowchart TD
    Setup["<b>Volebná autorita</b><br/>príprava setup.json, kľúče a obvody"]
    Client["<b>Klient / Volič</b><br/>výber kandidáta, ZKP, podpis a overenie"]
    Board["<b>Verejná nástenka (BB)</b><br/>beží na Autorite 0 (:8540)<br/>voting → checking → sealed"]

    N0["<b>Autorita 0</b><br/>https://localhost:8540<br/>(pk₀, sk₀) + sčítanie"]
    N1["<b>Autorita 1</b><br/>https://localhost:8541<br/>vlastné (pk₁, sk₁)"]
    N2["<b>Autorita 2</b><br/>https://localhost:8542<br/>vlastné (pk₂, sk₂)"]

    Setup -->|"manifest setup.json a kľúče"| Client
    Setup -->|"parametre a obvody"| Board
    Client -->|"HTTPS (TLS 1.3): hlas + ZKP"| Board
    Board -->|"potvrdenie receipt a výsledok"| Client

    Board -.->|"obálka 0"| N0
    Board -.->|"obálka 1"| N1
    Board -.->|"obálka 2"| N2

    N1 -->|"ACK + čiastkový súčet 1"| N0
    N2 -->|"ACK + čiastkový súčet 2"| N0
```

- **Volebný server:** zahŕňa prípravu volieb (volebná autorita podpíše nemenný `setup.json`) a trojicu HTTPS uzlov (sčítacie autority `0`, `1`, `2` na portoch `8540–8542`).
- **Verejná nástenka:** v lokálnom nasadení beží na Autorite `0` (`:8540`), overuje prichádzajúce hlasy, vydáva podpísané potvrdenie `receipt` a riadi fázy volieb.
- **Klient / volič:** zakóduje voľbu, rozdelí ju na tri náhodné podiely a odošle na nástenku jeden podpísaný hlasovací lístok (`ballot`) obsahujúci **3 šifrované obálky**, **3 záväzky BDLOP** a **1 spoločný dôkaz Ligero**. Po voľbách dokáže nezávisle overiť `result.json` aj vlastné `receipt`.
- **Sčítanie:** po uzavretí hlasovania každá autorita overí dôkazy z nástenky, otvorí iba **svoje** obálky kľúčom `kem.sk`, skontroluje ich voči záväzkom (pri chybe podá overiteľnú námietku `dec_k`), sčíta svoje podiely do jedného čiastkového súčtu a pošle ho zašifrovaný Autorite `0`. Tá spojí všetky tri čiastkové súčty a vytvorí konečný dôkaz `result`.

> Podrobný opis protokolu, mriežkových primitívov, správy kľúčov a optimalizácií sa nachádza v praktickej časti diplomovej práce.

---

## 2. Požiadavky a preklad

Knižnice `cpp-httplib`, `nlohmann/json` a submodul `libiop` (`circomlib`) sú priamo v repozitári. Knižnice **`liboqs`**, **`zstd`** a **`simdjson`** sťahuje a staticky kompiluje CMake automaticky cez `FetchContent`.

### Linux / WSL 2 (Ubuntu)
Testované s **GCC 14.3** (min. 14), **CMake 4.2.3** (min. 3.20), **OpenSSL 4.1.1** (min. 3.5) a **Circom 2.2.3** (min. 2.2.3):

```bash
sudo apt update
sudo apt install build-essential cmake git pkg-config g++-14 \
  libssl-dev libgmp-dev libboost-program-options-dev libsodium-dev zlib1g-dev

git submodule update --init --recursive
make JOBS=4
```

Po preklade ostane jediná staticky zlinkovaná binárka `build/pqkryvos`.

### Windows (64-bit)
Preklad využíva **WinLibs MinGW-w64 POSIX UCRT** (min. GCC 14), **CMake** (min. 3.20), oficiálny inštalátor **OpenSSL 4.1.1** (`OpenSSL-x64-hybridCRT`, min. 3.5), **Circom 2.2.3** a podporné statické knižnice (GMP, Boost `program_options`, `libsodium`):

```powershell
git submodule update --init --recursive
cmake -S . -B build -G "MinGW Makefiles" ^
  -DOPENSSL_ROOT_DIR="C:\Program Files\OpenSSL"
cmake --build build --parallel 4
```

> Presné odkazy na inštalátory, nastavenie `PATH` / `CPATH` / `LIBRARY_PATH` a kompletnú tabuľku verzií obsahuje Príloha A diplomovej práce.

---

## 3. Spustenie a používanie

### Interaktívne menu
Spustením bez argumentov sa otvorí slovenské terminálové menu (vo Windowse použite `pqkryvos.exe`):

```bash
./build/pqkryvos
```

```text
=== Volebny system PQKryvos ===
1) Volebny server (priprava volieb, kandidati, autority)
2) Volebna nastenka (spustenie alebo stav nastenky)
3) Klient / volic (vyber kandidata, hlasovanie, overenie)
0) Koniec
Vyberte moznost [1]:
```

Typický priebeh v dvoch termináloch:
1. **Terminál 1:** `1) Volebny server` $\rightarrow$ `1) Pripravit nove volby` (zadáte počet a mená kandidátov, počet voličov, režim `hidden`/`public` a spustíte všetky 3 HTTPS autority).
2. **Terminál 2:** `3) Klient / volic` $\rightarrow$ `1) Odovzdat hlas` (a voliteľne `2) Volebna nastenka` pre overený náhľad prijatých hlasov).
3. **Terminál 1:** zadanie príkazu `ukoncit` (uzavretie, kontrola podielov, sčítanie a uloženie `result.json`).
4. **Terminál 2:** `3) Klient / volic` $\rightarrow$ `2) Overit konecny vysledok a potvrdenie volica`.

### Rýchle demo a základné CLI prepínače

```bash
# Kompletné lokálne demo (4 kandidáti, 4 hlasy: 1, 3, 1, 0)
./build/pqkryvos --demo public 1,3,1,0 4
./build/pqkryvos --demo hidden 1,3,1,0 4

# Manuálna príprava volieb a lokálnych ML-DSA-65 TLS certifikátov
./build/pqkryvos --setup election-01 4 public 4
./build/pqkryvos --certs certs/demo-01
```

Podrobný návod na manuálne spustenie všetkých troch autorít, odovzdanie hlasov a overenie z príkazového riadka uvádza Príloha A diplomovej práce.

---

## 4. Štruktúra repozitára

```text
pqkryvos_dp_2026/
├── CMakeLists.txt, Makefile, README.md
├── src/                  # Jadro protokolu v C++20 (main, setup, board, server, client, crypto, bdlop, ...)
└── libs/
    ├── circuits/         # Aritmetické obvody v jazyku Circom (pqkryvos, mlkem_decryption, field_transform)
    ├── proof/            # Rýchla aritmetika Goldilocks a natívne vyhodnotenie obvodov
    ├── headers/          # cpp-httplib, nlohmann/json
    └── pqkryvos/         # Submodul s knižnicou libiop (Ligero) a circomlib
```
