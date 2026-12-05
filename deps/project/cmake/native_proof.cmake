# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/cmake/native_proof.cmake
# Verzia: 0.2.0
# Datum: 02.12.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Spolocne zostavenie Ligero a testu Goldilocks.
# Vyuzite zdroje: https://cmake.org/cmake/help/latest/

set(proof "${CMAKE_CURRENT_LIST_DIR}/../proof")
add_executable(pqvote-proof
    "${proof}/proof_tool.cpp"
    "${proof}/native_assignment.cpp"
    "${proof}/fast_goldilocks.cpp")
target_include_directories(pqvote-proof BEFORE PRIVATE
    "${proof}/field_overlay"
    "${proof}")
target_include_directories(pqvote-proof PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_LIST_DIR}/../../headers")
target_compile_definitions(pqvote-proof PRIVATE USE_GOLDILOCKS)
target_compile_features(pqvote-proof PRIVATE cxx_std_20)
target_link_libraries(pqvote-proof PRIVATE iop gmp gmpxx simdjson)
if(MINGW)
    target_link_options(pqvote-proof PRIVATE -s)
endif()

add_executable(pqvote-fast-field-tests
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fast_goldilocks_tests.cpp"
    "${proof}/fast_goldilocks.cpp")
target_include_directories(pqvote-fast-field-tests PRIVATE
    "${proof}/field_overlay"
    "${proof}"
    "${CMAKE_SOURCE_DIR}/depends/libff"
    "${CMAKE_SOURCE_DIR}/depends/libfqfft")
target_compile_features(pqvote-fast-field-tests PRIVATE cxx_std_20)
target_link_libraries(pqvote-fast-field-tests PRIVATE ff gmpxx gmp)
if(NOT WIN32)
    add_test(NAME pqvote-fast-field COMMAND pqvote-fast-field-tests)
endif()
