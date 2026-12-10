# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: Makefile
# Verzia: 0.4.0
# Datum: 05.12.2026
# Autor: Kamil Berecky
# Popis: Zostavenie jedineho samostatneho programu build/pqkryvos s
# automatickym vycistenim pracovnych prekladovych suborov po dokonceni.
# Vyuzite zdroje: https://www.gnu.org/software/make/manual/

SHELL := /usr/bin/env bash
JOBS ?= 4
BUILD := build
WORK := $(BUILD)/.work
PROOF_SRC := $(WORK)/native-proof-src
PROOF_BLD := $(WORK)/native-proof-bld
APP_BLD := $(WORK)/app-bld
CIRCOM ?= $(shell command -v circom 2>/dev/null || echo $(HOME)/.cargo/bin/circom)
PROOF_CXX ?= $(shell command -v g++-14 2>/dev/null || echo c++)
OPENSSL_ROOT_DIR ?= $(HOME)/openssl-4.1

.PHONY: all build demo clean
all: build

build:
	@set -euo pipefail; \
	test -x "$(CIRCOM)" || { echo "circom not found at $(CIRCOM)" >&2; exit 1; }; \
	rm -rf "$(WORK)"; \
	mkdir -p "$(WORK)"; \
	cp -a libs/pqkryvos/libiop "$(PROOF_SRC)"; \
	ligero="$(PROOF_SRC)/libiop/protocols/encoded/ligero/ligero.tcc"; \
	sed -i '/libff::leave_block("Generate extended witness and auxiliary witness")/i\    auxiliary_only_witness.resize(this->matrix_width_, FieldT(0));' "$$ligero"; \
	sed -i 's/\&auxiliary_only_witness\[start\]/auxiliary_only_witness.data() + start/; s/\&auxiliary_only_witness\[end\]/auxiliary_only_witness.data() + end/' "$$ligero"; \
	fft="$(PROOF_SRC)/libiop/algebra/fft.tcc"; \
	sed -i '/        for (size_t k = 0; k < n; k += 2\*m)/i\        #pragma omp parallel for schedule(static) if(n >= 32768)' "$$fft"; \
	sed -i \
	    -e '/^[[:space:]]*algebra\/curves\/.*\.cpp[[:space:]]*$$/d' \
	    -e '/^[[:space:]]*algebra\/fields\/binary\/.*\.cpp[[:space:]]*$$/d' \
	    -e '/algebra\/fields\/goldilocks_field\.cpp[[:space:]]*$$/d' \
	    -e '/algebra\/fields\/goldilocks_pp\.cpp[[:space:]]*$$/d' \
	    "$(PROOF_SRC)/depends/libff/libff/CMakeLists.txt"; \
	printf '\ninclude("%s/libs/proof/native_proof.cmake")\n' "$(CURDIR)" \
	    >> "$(PROOF_SRC)/main/CMakeLists.txt"; \
	cmake -S "$(PROOF_SRC)" -B "$(PROOF_BLD)" \
	    -DCMAKE_CXX_COMPILER="$(PROOF_CXX)" \
	    -DCMAKE_BUILD_TYPE=Release \
	    -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG -march=native -flto" \
	    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
	    -DBENCHMARK_ENABLE_TESTING=OFF \
	    -DMULTICORE=ON \
	    -DUSE_ASM=OFF \
	    -DWITH_PROCPS=OFF; \
	cmake --build "$(PROOF_BLD)" --target pqvote-proof -j"$(JOBS)"; \
	cmake -S . -B "$(APP_BLD)" \
	    -DCMAKE_BUILD_TYPE=Release \
	    -DOPENSSL_ROOT_DIR="$(OPENSSL_ROOT_DIR)" \
	    -DPQVOTE_PROOF_BIN="$(CURDIR)/$(PROOF_BLD)/main/pqvote-proof" \
	    -DPQVOTE_CIRCOM_BIN="$(CIRCOM)"; \
	cmake --build "$(APP_BLD)" --target pqkryvos -j"$(JOBS)"; \
	cp "$(APP_BLD)/pqkryvos" "$(BUILD)/pqkryvos"; \
	rm -rf "$(WORK)"; \
	echo "Built standalone binary: $(BUILD)/pqkryvos"

demo:
	@if [ ! -x "$(BUILD)/pqkryvos" ]; then $(MAKE) build JOBS=$(JOBS); fi
	./$(BUILD)/pqkryvos --demo $(TALLY_MODE)

clean:
	rm -rf "$(BUILD)"
