# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: Makefile
# Verzia: 0.3.0
# Datum: 05.12.2026
# Autor: Kamil Berecky (autor projektu)
# Popis: Zostavenie, testy a terminalove demo volebneho systemu.
# Vyuzite zdroje: https://www.gnu.org/software/make/manual/
# Podrobnosti: docs/USAGE.md

JOBS ?= 2
BUILD := build
SCRIPTS := scripts

.PHONY: all build test clean demo
all: build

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
	bash $(SCRIPTS)/run_demo.sh
