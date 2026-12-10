# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: CMakeLists.txt
# Verzia: 0.4.0
# Datum: 05.12.2026
# Autor: Kamil Berecky
# Popis: Zostavenie jedineho samostatneho programu pqkryvos so vsetkymi
# zavislostami zabalenymi do operacnej pamate.
# Vyuzite zdroje: https://cmake.org/cmake/help/latest/

cmake_minimum_required(VERSION 3.20)
project(pqkryvos_voting_system VERSION 0.4.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(OPENSSL_ROOT_DIR)
    find_path(OPENSSL_INCLUDE_DIR NAMES openssl/ssl.h
        PATHS "${OPENSSL_ROOT_DIR}/include"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_library(OPENSSL_SSL_STATIC NAMES libssl.a
        PATHS "${OPENSSL_ROOT_DIR}/lib" "${OPENSSL_ROOT_DIR}/lib64"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
    find_library(OPENSSL_CRYPTO_STATIC NAMES libcrypto.a
        PATHS "${OPENSSL_ROOT_DIR}/lib" "${OPENSSL_ROOT_DIR}/lib64"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
    if(OPENSSL_SSL_STATIC AND OPENSSL_CRYPTO_STATIC)
        set(OPENSSL_SSL_LIBRARY "${OPENSSL_SSL_STATIC}")
        set(OPENSSL_CRYPTO_LIBRARY "${OPENSSL_CRYPTO_STATIC}")
    endif()
endif()
find_package(OpenSSL 4.1 REQUIRED COMPONENTS Crypto SSL)
find_package(Threads REQUIRED)
if(NOT WIN32)
    if(NOT OPENSSL_SSL_STATIC)
        find_library(OPENSSL_SSL_STATIC NAMES libssl.a)
    endif()
    if(NOT OPENSSL_CRYPTO_STATIC)
        find_library(OPENSSL_CRYPTO_STATIC NAMES libcrypto.a)
    endif()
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

option(PQVOTE_PORTABLE "Build portable x86-64 binary without -march=native" OFF)

if(NOT PQVOTE_CIRCOM_BIN)
    find_program(PQVOTE_CIRCOM_BIN NAMES circom circom.exe)
endif()
if(NOT PQVOTE_CIRCOM_BIN OR NOT EXISTS "${PQVOTE_CIRCOM_BIN}")
    message(FATAL_ERROR "Set PQVOTE_CIRCOM_BIN to circom compiler binary")
endif()

if(NOT PQVOTE_PROOF_BIN)
    set(_proof_src "${CMAKE_BINARY_DIR}/.proof-src")
    set(_proof_bld "${CMAKE_BINARY_DIR}/.proof-bld")
    if(WIN32)
        set(_proof_out "${_proof_bld}/main/pqvote-proof.exe")
    else()
        set(_proof_out "${_proof_bld}/main/pqvote-proof")
    endif()
    if(NOT EXISTS "${_proof_out}")
        message(STATUS "Preparing and building pqvote-proof automatically...")
        execute_process(
            COMMAND "${CMAKE_COMMAND}"
                "-DSRC_DIR=${CMAKE_SOURCE_DIR}/libs/pqkryvos/libiop"
                "-DDST_DIR=${_proof_src}"
                "-DPROOF_CMAKE=${CMAKE_SOURCE_DIR}/libs/proof/native_proof.cmake"
                -P "${CMAKE_SOURCE_DIR}/cmake/prepare_libiop.cmake"
            RESULT_VARIABLE _prep_rc)
        if(NOT _prep_rc EQUAL 0)
            message(FATAL_ERROR "Failed to prepare libiop sources")
        endif()

        set(_proof_cxx_flags "-O3 -DNDEBUG -flto")
        if(NOT PQVOTE_PORTABLE)
            string(APPEND _proof_cxx_flags " -march=native")
        endif()
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 15)
            string(APPEND _proof_cxx_flags " -Wno-template-body")
        endif()

        set(_proof_cfg_args
            -S "${_proof_src}"
            -B "${_proof_bld}"
            -G "${CMAKE_GENERATOR}"
            "-DCMAKE_BUILD_TYPE=Release"
            "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}"
            "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
            "-DCMAKE_CXX_FLAGS_RELEASE=${_proof_cxx_flags}"
            "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"
            "-DPQVOTE_PORTABLE=${PQVOTE_PORTABLE}"
            -DBENCHMARK_ENABLE_TESTING=OFF
            -DBoost_USE_STATIC_LIBS=ON
            -DMULTICORE=ON
            -DUSE_ASM=OFF
            -DWITH_PROCPS=OFF)

        if(WIN32 AND MINGW)
            get_filename_component(_mingw_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
            get_filename_component(_mingw_root "${_mingw_bin}" DIRECTORY)
            if(EXISTS "${_mingw_bin}/gcc-ar.exe")
                list(APPEND _proof_cfg_args
                    "-DCMAKE_AR=${_mingw_bin}/gcc-ar.exe"
                    "-DCMAKE_RANLIB=${_mingw_bin}/gcc-ranlib.exe")
            endif()
            if(EXISTS "${_mingw_root}/lib/libgmp.a")
                list(APPEND _proof_cfg_args
                    "-DGMP_INCLUDE_DIR=${_mingw_root}/include"
                    "-DGMP_LIBRARY=${_mingw_root}/lib/libgmp.a"
                    "-DGMP_LIBRARIES=${_mingw_root}/lib/libgmp.a"
                    "-DCMAKE_FIND_LIBRARY_SUFFIXES=.a;.dll.a")
            endif()
        endif()

        execute_process(
            COMMAND "${CMAKE_COMMAND}" ${_proof_cfg_args}
            RESULT_VARIABLE _cfg_rc)
        if(NOT _cfg_rc EQUAL 0)
            message(FATAL_ERROR "Failed to configure pqvote-proof")
        endif()

        execute_process(
            COMMAND "${CMAKE_COMMAND}" --build "${_proof_bld}" --target pqvote-proof --parallel 4
            RESULT_VARIABLE _bld_rc)
        if(NOT _bld_rc EQUAL 0)
            message(FATAL_ERROR "Failed to build pqvote-proof")
        endif()
    endif()
    set(PQVOTE_PROOF_BIN "${_proof_out}")
endif()

if(NOT EXISTS "${PQVOTE_PROOF_BIN}")
    message(FATAL_ERROR "PQVOTE_PROOF_BIN not found: ${PQVOTE_PROOF_BIN}")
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
    if(MINGW)
        target_sources(pqkryvos PRIVATE src/win_vsnprintf.c)
    else()
        target_sources(pqkryvos PRIVATE libs/proof/utf8.rc)
    endif()
    target_compile_definitions(pqkryvos PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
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
    target_compile_options(pqkryvos PRIVATE
        -Wall -Wextra -Wpedantic
        $<$<CONFIG:Release>:-O3>
        $<$<AND:$<CONFIG:Release>,$<NOT:$<BOOL:${PQVOTE_PORTABLE}>>>:-march=native>)
    target_link_options(pqkryvos PRIVATE -static -s)
else()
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
        "${ZLIB_STATIC}"
        Threads::Threads
        ${CMAKE_DL_LIBS})
    target_compile_options(pqkryvos PRIVATE
        -Wall -Wextra -Wpedantic
        $<$<CONFIG:Release>:-O3>
        $<$<AND:$<CONFIG:Release>,$<NOT:$<BOOL:${PQVOTE_PORTABLE}>>>:-march=native>)
    if(UNIX AND NOT APPLE)
        target_link_options(pqkryvos PRIVATE -static-libstdc++ -static-libgcc -s)
    endif()
endif()
