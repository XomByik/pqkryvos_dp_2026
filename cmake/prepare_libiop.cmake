# Cross-platform priprava a patchovanie submodulu libiop pre pqvote-proof.
# Pouzitie: cmake -DSRC_DIR=... -DDST_DIR=... -DPROOF_CMAKE=... -P cmake/prepare_libiop.cmake

if(NOT DEFINED SRC_DIR OR NOT DEFINED DST_DIR OR NOT DEFINED PROOF_CMAKE)
    message(FATAL_ERROR "SRC_DIR, DST_DIR and PROOF_CMAKE must be defined")
endif()

file(REMOVE_RECURSE "${DST_DIR}")
file(MAKE_DIRECTORY "${DST_DIR}")
file(COPY "${SRC_DIR}/" DESTINATION "${DST_DIR}")

# 1. Oprava alokacie auxiliary_only_witness v ligero.tcc
set(_ligero "${DST_DIR}/libiop/protocols/encoded/ligero/ligero.tcc")
file(READ "${_ligero}" _c)
string(REPLACE
    "libff::leave_block(\"Generate extended witness and auxiliary witness\")"
    "auxiliary_only_witness.resize(this->matrix_width_, FieldT(0));\n    libff::leave_block(\"Generate extended witness and auxiliary witness\")"
    _c "${_c}")
string(REPLACE "&auxiliary_only_witness[start]" "auxiliary_only_witness.data() + start" _c "${_c}")
string(REPLACE "&auxiliary_only_witness[end]" "auxiliary_only_witness.data() + end" _c "${_c}")
file(WRITE "${_ligero}" "${_c}")

# 2. Paralelizacia motylika FFT cez OpenMP v fft.tcc
set(_fft "${DST_DIR}/libiop/algebra/fft.tcc")
file(READ "${_fft}" _c)
string(REPLACE
    "        for (size_t k = 0; k < n; k += 2*m)"
    "        #pragma omp parallel for schedule(static) if(n >= 32768)\n        for (size_t k = 0; k < n; k += 2*m)"
    _c "${_c}")
file(WRITE "${_fft}" "${_c}")

# 3. Odstranenie nepotrebnych kriviek/poli z libff/CMakeLists.txt
set(_libff "${DST_DIR}/depends/libff/libff/CMakeLists.txt")
file(STRINGS "${_libff}" _lines)
set(_filtered "")
foreach(_line IN LISTS _lines)
    if(_line MATCHES "^[ \t]*algebra/curves/.*\\.cpp[ \t]*$" OR
       _line MATCHES "^[ \t]*algebra/fields/binary/.*\\.cpp[ \t]*$" OR
       _line MATCHES "algebra/fields/goldilocks_field\\.cpp[ \t]*$" OR
       _line MATCHES "algebra/fields/goldilocks_pp\\.cpp[ \t]*$")
        continue()
    endif()
    string(APPEND _filtered "${_line}\n")
endforeach()
file(WRITE "${_libff}" "${_filtered}")

# 4. Prenositelnost u_long -> unsigned long pre Windows MinGW
foreach(_sub IN ITEMS
    "${DST_DIR}/libiop/algebra/field_subset/subgroup.hpp"
    "${DST_DIR}/libiop/algebra/field_subset/subgroup.tcc")
    file(READ "${_sub}" _c)
    string(REGEX REPLACE "(^|[^A-Za-z0-9_])u_long([^A-Za-z0-9_]|$)" "\\1unsigned long\\2" _c "${_c}")
    file(WRITE "${_sub}" "${_c}")
endforeach()

# 5. Pripojenie native_proof.cmake do main/CMakeLists.txt
file(APPEND "${DST_DIR}/main/CMakeLists.txt" "\ninclude(\"${PROOF_CMAKE}\")\n")
