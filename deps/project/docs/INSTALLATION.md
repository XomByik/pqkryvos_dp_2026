# Zostavenie príkazovej verzie

Klient, tri sčítacie autority, generátor volieb a dôkazový nástroj sú
samostatné príkazové programy. Pred prvým zostavením si pripravíme
kompilátor C++20, CMake, Git, OpenSSL 3.5 alebo novší, GMP, libsodium
a simdjson. Použijeme nainštalované OpenSSL s vývojovými hlavičkami
a knižnicami. V klone Git načítame podmoduly príkazom
`git submodule update --init --recursive`. Zdrojový archív už obsahuje
Ligero a circomlib. Prvé zostavenie môže stiahnuť liboqs a zstd cez CMake.

## Linux a WSL

V Ubuntu nainštalujeme vývojové balíky:

```bash
sudo apt install build-essential cmake git pkg-config libssl-dev libgmp-dev \
  libboost-program-options-dev libsimdjson-dev libsodium-dev jq iproute2
make
```

V Ubuntu 26.04 doplníme balík `g++-14`. Dôkazový nástroj používa GCC 14
pre kompatibilitu s prevzatou knižnicou Ligero. Ostatné programy
zostavíme systémovým kompilátorom.

Ak distribúcia dodáva OpenSSL starší ako 3.5, nainštalujeme podporovanú
verziu z [oficiálnych zdrojov](https://openssl-library.org/source/) mimo
repozitára. Pri neštandardnom umiestnení nastavíme koreň inštalácie.
CMake z neho načíta knižnice a pomocné skripty použijú príslušný
program `openssl`.

```bash
export OPENSSL_ROOT_DIR=/opt/openssl-3.5
make test
```

`make test` zostaví programy a spustí aritmetické a kryptografické testy.
`make demo` navyše vygeneruje dočasné parlamentné voľby, odovzdá dva
hlasy a overí sčítanie. Tento krok vyžaduje Circom s podporou poľa
Goldilocks (overená verzia 2.2.3) a voľné lokálne porty 8540 až 8542.
Ak Circom nemáme v `PATH`, môžeme jeho cestu nastaviť v `CIRCOM`.
Samostatný postup pre ručné hlasovanie je v [prevádzke](USAGE.md).

## Windows

Nainštalujeme Git, CMake a MinGW-w64 pre x86-64 s GCC, GNU Make
(`mingw32-make.exe`) a runtime knižnicami. V PowerShelli pridáme
priečinok MinGW do `PATH` a z koreňa repozitára spustíme zostavenie
a testy:

```powershell
$env:MINGW_BIN = 'C:\MinGW\bin'
$env:PATH = "$env:MINGW_BIN;$env:PATH"
mingw32-make
mingw32-make test
```

Ak je GNU Make dostupný aj pod názvom `make`, môžeme použiť príkazy
`make` a `make test`. Nastavením `JOBS=4` pri príkaze zmeníme počet
paralelných úloh zostavenia.

Zostavenie použije inštaláciu OpenSSL, ktorej `openssl.exe` nájde
v `PATH`. Ak máme viac inštalácií, vyberieme jednu nastavením
`$env:OPENSSL_ROOT_DIR = 'C:\OpenSSL-4.1'` pred spustením `mingw32-make`.
Potrebujeme x64 inštaláciu s hlavičkami, importnými knižnicami a DLL.
DLL z nej sa skopírujú vedľa programov, aby Windows načítal rovnaké
knižnice aj v prítomnosti iných verzií OpenSSL. Ostatné závislosti
dôkazového programu zabezpečí vcpkg. Výstup uložíme do priečinka
`%LOCALAPPDATA%\pqkryvos-windows\cli`. Pre ručné hlasovanie
pripravíme obvody cez linuxový skript v Linuxe alebo WSL a finalizujeme
nastavenie s dôkazovým programom, ktorý budeme používať pri hlasovaní.
Pri presune balíka nastavíme `PQVOTE_NATIVE_PROOF` na úplnú cestu
k pribalenému `pqvote-proof.exe`.
Pri použití jednej sady na oboch platformách môžeme pred finalizáciou
zahrnúť druhú binárku cez `PQVOTE_ADDITIONAL_PROOF`. Podpísaný manifest
viaže nastavenie na konkrétne binárky a obvody.

Zostavené programy, súkromné kľúče, certifikáty a generované volebné
artefakty sa vytvárajú lokálne. Ich veľkosť závisí od zvolených volieb
a použitých nástrojov.
