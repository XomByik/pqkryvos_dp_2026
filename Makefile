# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: Makefile
# Verzia: 0.2.0
# Datum: 02.12.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Zostavenie a testy volebneho systemu v Linuxe a vo Windows.
# Vyuzite zdroje: https://www.gnu.org/software/make/manual/
# https://cmake.org/cmake/help/latest/manual/cmake.1.html
# Podrobnosti: deps/project/docs/INSTALLATION.md

JOBS ?= 2
SCRIPTS := deps/project/scripts

.PHONY: all build test clean
all: build

ifeq ($(OS),Windows_NT)
# Windows zostavuje nativne pomocou MinGW a vcpkg.
POWERSHELL := powershell.exe -NoProfile -ExecutionPolicy Bypass

build test clean:
	$(POWERSHELL) -File "$(CURDIR)/$(SCRIPTS)/make.ps1" -Action $@ -Jobs $(JOBS)
else
BUILD := build

.PHONY: demo

build:
	cmake -S . -B $(BUILD) -U 'OPENSSL_*' -DCMAKE_BUILD_TYPE=Release
	cmake --build $(BUILD) --parallel $(JOBS)
	JOBS=$(JOBS) bash $(SCRIPTS)/build_native_proof.sh

test: build
	ctest --test-dir $(BUILD) --output-on-failure

clean:
	if [ -f "$(BUILD)/CMakeCache.txt" ]; then \
	    cmake --build "$(BUILD)" --target clean; \
	fi
	if [ -f "$(BUILD)/native-proof-host/CMakeCache.txt" ]; then \
	    cmake --build "$(BUILD)/native-proof-host" --target clean; \
	fi

demo: test
	bash $(SCRIPTS)/test_parliamentary_election.sh
endif
