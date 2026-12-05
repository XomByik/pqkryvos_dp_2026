# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: CMakeLists.txt
# Verzia: 0.4.0
# Datum: 05.12.2026
# Autor: Kamil Berecky (autor projektu)
# Popis: Zostavenie jedineho samostatneho programu pqkryvos so vsetkymi
# zavislostami zabalenymi do operacnej pamate.
# Vyuzite zdroje: https://cmake.org/cmake/help/latest/
# Podrobnosti: docs/USAGE.md

cmake_minimum_required(VERSION 3.20)
project(pqkryvos_voting_system VERSION 0.4.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MINGW AND OPENSSL_ROOT_DIR)
    find_path(OPENSSL_INCLUDE_DIR NAMES openssl/ssl.h
        PATHS "${OPENSSL_ROOT_DIR}/include"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_library(OPENSSL_SSL_STATIC NAMES libssl.a
        PATHS "${OPENSSL_ROOT_DIR}/lib"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
    find_library(OPENSSL_CRYPTO_STATIC NAMES libcrypto.a
        PATHS "${OPENSSL_ROOT_DIR}/lib"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
    if(OPENSSL_SSL_STATIC AND OPENSSL_CRYPTO_STATIC)
        set(OPENSSL_SSL_LIBRARY "${OPENSSL_SSL_STATIC}")
        set(OPENSSL_CRYPTO_LIBRARY "${OPENSSL_CRYPTO_STATIC}")
    endif()
endif()
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto SSL)
find_package(Threads REQUIRED)
if(NOT WIN32)
    find_library(OPENSSL_SSL_STATIC NAMES libssl.a)
    find_library(OPENSSL_CRYPTO_STATIC NAMES libcrypto.a)
    find_library(ZLIB_STATIC NAMES libz.a z REQUIRED)
endif()

include(FetchContent)
set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(ZSTD_LEGACY_SUPPORT OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zstd
    GIT_REPOSITORY https://github.com/facebook/zstd.git
    GIT_TAG ac66b19e6bd6b83238bf008eecc1298105298532
    SOURCE_SUBDIR build/cmake)
FetchContent_MakeAvailable(zstd)

set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "Build liboqs library only" FORCE)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_768;SIG_ml_dsa_65" CACHE STRING
    "Algorithms required by the voting system" FORCE)
set(OQS_USE_OPENSSL ON CACHE BOOL "Use OpenSSL backend" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build liboqs statically" FORCE)
FetchContent_Declare(liboqs
    GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git
    GIT_TAG 3cedd464f74c1641da72bc88fc92cda7a280c851)
FetchContent_MakeAvailable(liboqs)
set(PQVOTE_OQS_INCLUDE "${liboqs_BINARY_DIR}/include")
if(TARGET OQS::oqs)
    set(PQVOTE_OQS_TARGET OQS::oqs)
else()
    set(PQVOTE_OQS_TARGET oqs)
endif()

add_executable(pack-assets libs/proof/pack_assets.cpp)
target_link_libraries(pack-assets PRIVATE libzstd_static)

if(NOT PQVOTE_PROOF_BIN OR NOT EXISTS "${PQVOTE_PROOF_BIN}")
    message(FATAL_ERROR "Set PQVOTE_PROOF_BIN to built pqvote-proof binary")
endif()
if(NOT PQVOTE_CIRCOM_BIN OR NOT EXISTS "${PQVOTE_CIRCOM_BIN}")
    message(FATAL_ERROR "Set PQVOTE_CIRCOM_BIN to circom compiler binary")
endif()

set(CIRCOMLIB_DIR
    "${CMAKE_SOURCE_DIR}/libs/pqkryvos/circom/circuits/libs/node_modules/circomlib/circuits")
set(EMBEDDED_ASSETS_CPP "${CMAKE_BINARY_DIR}/embedded_assets.cpp")

if(WIN32)
    set(PQVOTE_PROOF_ASSET "bin/pqvote-proof.exe=${PQVOTE_PROOF_BIN}")
    set(PQVOTE_CIRCOM_ASSET "bin/circom.exe=${PQVOTE_CIRCOM_BIN}")
else()
    set(PQVOTE_PROOF_ASSET "bin/pqvote-proof=${PQVOTE_PROOF_BIN}")
    set(PQVOTE_CIRCOM_ASSET "bin/circom=${PQVOTE_CIRCOM_BIN}")
endif()

set(PQVOTE_EXTRA_ASSET_ARGS "")
if(PQVOTE_EXTRA_BIN_FILES)
    foreach(extra_file IN LISTS PQVOTE_EXTRA_BIN_FILES)
        get_filename_component(extra_name "${extra_file}" NAME)
        list(APPEND PQVOTE_EXTRA_ASSET_ARGS "bin/${extra_name}=${extra_file}")
    endforeach()
endif()

add_custom_command(
    OUTPUT "${EMBEDDED_ASSETS_CPP}"
    COMMAND pack-assets "${EMBEDDED_ASSETS_CPP}"
        "${PQVOTE_PROOF_ASSET}"
        "${PQVOTE_CIRCOM_ASSET}"
        ${PQVOTE_EXTRA_ASSET_ARGS}
        "circuits/pqkryvos.circom=${CMAKE_SOURCE_DIR}/libs/circuits/pqkryvos.circom"
        "circuits/mlkem_decryption.circom=${CMAKE_SOURCE_DIR}/libs/circuits/mlkem_decryption.circom"
        "circuits/field_transform.circom=${CMAKE_SOURCE_DIR}/libs/circuits/field_transform.circom"
        "libs/circomlib/circuits/bitify.circom=${CIRCOMLIB_DIR}/bitify.circom"
        "libs/circomlib/circuits/comparators.circom=${CIRCOMLIB_DIR}/comparators.circom"
        "libs/circomlib/circuits/aliascheck.circom=${CIRCOMLIB_DIR}/aliascheck.circom"
        "libs/circomlib/circuits/compconstant.circom=${CIRCOMLIB_DIR}/compconstant.circom"
        "libs/circomlib/circuits/binsum.circom=${CIRCOMLIB_DIR}/binsum.circom"
    DEPENDS pack-assets
        "${PQVOTE_PROOF_BIN}"
        "${PQVOTE_CIRCOM_BIN}"
        "${CMAKE_SOURCE_DIR}/libs/circuits/pqkryvos.circom"
        "${CMAKE_SOURCE_DIR}/libs/circuits/mlkem_decryption.circom"
        "${CMAKE_SOURCE_DIR}/libs/circuits/field_transform.circom"
    COMMENT "Packing runtime binaries and Circom circuits into RAM bundle")

add_executable(pqkryvos
    src/main.cpp
    src/crypto.cpp
    src/bdlop.cpp
    src/mlkem_relation.cpp
    src/pqkryvos.cpp
    src/runtime_bundle.cpp
    src/board.cpp
    src/server.cpp
    src/client.cpp
    src/setup.cpp
    "${EMBEDDED_ASSETS_CPP}")

target_include_directories(pqkryvos PRIVATE
    src
    libs/headers
    ${PQVOTE_OQS_INCLUDE})

target_compile_definitions(pqkryvos PRIVATE
    CPPHTTPLIB_OPENSSL_SUPPORT
    CPPHTTPLIB_ZSTD_SUPPORT)

if(WIN32)
    target_include_directories(pqkryvos PRIVATE "${OPENSSL_INCLUDE_DIR}")
    if(OPENSSL_SSL_STATIC AND OPENSSL_CRYPTO_STATIC)
        set(PQVOTE_SSL_LIBS "${OPENSSL_SSL_STATIC}" "${OPENSSL_CRYPTO_STATIC}")
    else()
        set(PQVOTE_SSL_LIBS OpenSSL::SSL OpenSSL::Crypto)
    endif()
    target_link_libraries(pqkryvos PRIVATE
        ${PQVOTE_OQS_TARGET}
        ${PQVOTE_SSL_LIBS}
        libzstd_static
        Threads::Threads
        ws2_32 crypt32 bcrypt)
    target_compile_options(pqkryvos PRIVATE -Wall -Wextra -Wpedantic)
    target_link_options(pqkryvos PRIVATE
        -static-libstdc++ -static-libgcc -Wl,-Bstatic -lwinpthread
        -Wl,-Bdynamic -s)
else()
    if(OPENSSL_SSL_STATIC AND OPENSSL_CRYPTO_STATIC)
        FetchContent_Declare(jitterentropy
            GIT_REPOSITORY https://github.com/smuellerDD/jitterentropy-library.git
            GIT_TAG v3.6.0)
        FetchContent_Populate(jitterentropy)
        add_library(jitterentropy_static STATIC
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-base.c"
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-gcd.c"
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-health.c"
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-noise.c"
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-sha3.c"
            "${jitterentropy_SOURCE_DIR}/src/jitterentropy-timer.c")
        target_include_directories(jitterentropy_static PUBLIC
            "${jitterentropy_SOURCE_DIR}")
        target_compile_options(jitterentropy_static PRIVATE -O0 -fwrapv)
        set(PQVOTE_SSL_LIBS
            "${OPENSSL_SSL_STATIC}"
            "${OPENSSL_CRYPTO_STATIC}"
            jitterentropy_static)
    else()
        set(PQVOTE_SSL_LIBS OpenSSL::SSL OpenSSL::Crypto)
    endif()

    target_link_libraries(pqkryvos PRIVATE
        ${PQVOTE_OQS_TARGET}
        ${PQVOTE_SSL_LIBS}
        libzstd_static
        "${ZLIB_STATIC}"
        Threads::Threads
        ${CMAKE_DL_LIBS})
    target_compile_options(pqkryvos PRIVATE -Wall -Wextra -Wpedantic)
    if(UNIX AND NOT APPLE)
        target_link_options(pqkryvos PRIVATE -static-libstdc++ -static-libgcc -s)
    endif()
endif()
