# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: libs/proof/native_proof.cmake
# Verzia: 0.4.0
# Datum: 05.12.2026
# Autor: Kamil Berecky (autor projektu)
# Popis: Staticke zostavenie nativneho Ligero dokazovacieho programu.
# Vyuzite zdroje: https://cmake.org/cmake/help/latest/

include(FetchContent)
set(SIMDJSON_JUST_LIBRARY ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(simdjson
    GIT_REPOSITORY https://github.com/simdjson/simdjson.git
    GIT_TAG v3.12.2)
FetchContent_MakeAvailable(simdjson)

set(proof "${CMAKE_CURRENT_LIST_DIR}")
add_executable(pqvote-proof
    "${proof}/proof_tool.cpp"
    "${proof}/native_assignment.cpp"
    "${proof}/fast_goldilocks.cpp")
target_include_directories(pqvote-proof BEFORE PRIVATE
    "${proof}/field_overlay"
    "${proof}")
target_include_directories(pqvote-proof PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_LIST_DIR}/../headers")
target_compile_definitions(pqvote-proof PRIVATE USE_GOLDILOCKS)
target_compile_features(pqvote-proof PRIVATE cxx_std_20)

find_library(GMPXX_STATIC NAMES libgmpxx.a gmpxx REQUIRED)
find_library(GMP_STATIC NAMES libgmp.a gmp REQUIRED)
find_library(SODIUM_STATIC NAMES libsodium.a sodium REQUIRED)

target_link_libraries(pqvote-proof PRIVATE
    iop simdjson
    "${GMPXX_STATIC}"
    "${GMP_STATIC}"
    "${SODIUM_STATIC}")

if(UNIX AND NOT APPLE)
    target_link_options(pqvote-proof PRIVATE
        -static-libstdc++ -static-libgcc -s)
endif()
