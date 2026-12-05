# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: CMakeLists.txt
# Verzia: 0.2.0
# Datum: 14.10.2026
# Autor: Kamil Berecky (autor projektu)
# Implementacne upravy: Codex
#
# Popis: C++20 jadro, tri HTTPS autority, klient, setup a testy protokolu.
# Vyuzite zdroje:
# - CMake: https://cmake.org/cmake/help/latest/
# Podrobnosti: deps/project/docs/INSTALLATION.md

cmake_minimum_required(VERSION 3.20)
project(pqkryvos_voting_system VERSION 0.2.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(MINGW AND OPENSSL_ROOT_DIR)
    # Pripnutie importnych kniznic pred tym, ako FindOpenSSL skontroluje vcpkg.
    find_path(OPENSSL_INCLUDE_DIR NAMES openssl/ssl.h
        PATHS "${OPENSSL_ROOT_DIR}/include"
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_library(LIB_EAY NAMES crypto libcrypto.lib
        PATHS "${OPENSSL_ROOT_DIR}" PATH_SUFFIXES lib lib64 lib/MinGW
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
    find_library(SSL_EAY NAMES ssl libssl.lib
        PATHS "${OPENSSL_ROOT_DIR}" PATH_SUFFIXES lib lib64 lib/MinGW
        NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH REQUIRED)
endif()
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto SSL)
if(MINGW AND OPENSSL_ROOT_DIR)
    file(REAL_PATH "${OPENSSL_ROOT_DIR}" openssl_root)
    foreach(component IN ITEMS Crypto SSL)
        get_target_property(library OpenSSL::${component} IMPORTED_LOCATION)
        file(REAL_PATH "${library}" openssl_library)
        cmake_path(IS_PREFIX openssl_root "${openssl_library}"
            NORMALIZE in_sdk)
        if(NOT in_sdk)
            message(FATAL_ERROR "Unexpected OpenSSL ${component}: ${library}")
        endif()
    endforeach()
endif()
find_package(Threads REQUIRED)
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
set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "Build the liboqs library only" FORCE)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_768;SIG_ml_dsa_65" CACHE STRING
    "Algorithms required by the voting system" FORCE)
set(OQS_USE_OPENSSL ON CACHE BOOL "Use the selected OpenSSL build" FORCE)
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

add_library(vote_core
    deps/project/src/crypto.cpp
    deps/project/src/vote_types.cpp
    deps/project/src/bdlop.cpp
    deps/project/src/mlkem_relation.cpp
    deps/project/src/field_transform.cpp
    deps/project/src/pqkryvos.cpp)
target_include_directories(vote_core
    PUBLIC deps/project/include deps/headers
    PRIVATE ${PQVOTE_OQS_INCLUDE})
target_link_libraries(vote_core PUBLIC
    OpenSSL::Crypto ${PQVOTE_OQS_TARGET} Threads::Threads
    PRIVATE libzstd_static)
if(WIN32)
    target_link_libraries(vote_core PUBLIC ws2_32 crypt32)
endif()
target_compile_definitions(vote_core PRIVATE
    PQVOTE_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
    PQVOTE_BUILD_DIR="${CMAKE_BINARY_DIR}")
if(MSVC)
    target_compile_options(vote_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(vote_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(vote-client client.cpp deps/project/src/transport.cpp)
add_executable(vote-node
    server.cpp board.cpp deps/project/src/transport.cpp)
foreach(role node client)
    target_link_libraries(vote-${role} PRIVATE
        vote_core OpenSSL::SSL libzstd_static)
    target_compile_definitions(vote-${role} PRIVATE
        CPPHTTPLIB_OPENSSL_SUPPORT CPPHTTPLIB_ZSTD_SUPPORT)
    if(MSVC)
        target_compile_options(vote-${role} PRIVATE /W4 /permissive-)
    else()
        target_compile_options(vote-${role} PRIVATE
            -Wall -Wextra -Wpedantic)
    endif()
endforeach()

add_executable(vote-setup deps/project/proof/protocol_setup.cpp)
target_link_libraries(vote-setup PRIVATE vote_core)
target_compile_definitions(vote-setup PRIVATE
    PQVOTE_PROJECT_ROOT="${CMAKE_SOURCE_DIR}"
    PQVOTE_BUILD_DIR="${CMAKE_BINARY_DIR}")
if(MSVC)
    target_compile_options(vote-setup PRIVATE /W4 /permissive-)
else()
    target_compile_options(vote-setup PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(vote-tests deps/project/tests/vote_tests.cpp)
    target_link_libraries(vote-tests PRIVATE vote_core)
    add_test(NAME vote-crypto COMMAND vote-tests)
    add_executable(bdlop-tests deps/project/tests/bdlop_tests.cpp)
    target_link_libraries(bdlop-tests PRIVATE vote_core)
    add_test(NAME vote-bdlop-commitments COMMAND bdlop-tests)
    add_executable(bdlop-portable-tests
        deps/project/tests/bdlop_tests.cpp deps/project/src/bdlop.cpp)
    target_include_directories(bdlop-portable-tests PRIVATE
        deps/project/include)
    target_link_libraries(bdlop-portable-tests PRIVATE OpenSSL::Crypto)
    target_compile_definitions(
        bdlop-portable-tests PRIVATE PQVOTE_FORCE_PORTABLE_ARITHMETIC)
    add_test(NAME vote-bdlop-portable COMMAND bdlop-portable-tests)
    add_executable(mlkem-relation-tests
        deps/project/tests/mlkem_relation_tests.cpp)
    target_link_libraries(mlkem-relation-tests PRIVATE vote_core)
    add_test(NAME vote-mlkem-decryption COMMAND mlkem-relation-tests)
    add_executable(protocol-tests deps/project/tests/protocol_tests.cpp)
    target_link_libraries(protocol-tests PRIVATE vote_core)
    if(WIN32 AND CMAKE_VERSION VERSION_GREATER_EQUAL "3.22")
        get_filename_component(
            PQVOTE_COMPILER_RUNTIME_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
        if(VCPKG_INSTALLED_DIR AND VCPKG_TARGET_TRIPLET)
            set(PQVOTE_VCPKG_RUNTIME_DIR
                "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin")
            set_property(TEST
                vote-crypto vote-bdlop-commitments
                vote-bdlop-portable
                vote-mlkem-decryption APPEND PROPERTY
                ENVIRONMENT_MODIFICATION
                "PATH=path_list_prepend:${PQVOTE_VCPKG_RUNTIME_DIR}")
        endif()
        set_property(TEST
            vote-crypto vote-bdlop-commitments
            vote-bdlop-portable
            vote-mlkem-decryption APPEND PROPERTY
            ENVIRONMENT_MODIFICATION
            "PATH=path_list_prepend:${PQVOTE_COMPILER_RUNTIME_DIR}")
    endif()
endif()
