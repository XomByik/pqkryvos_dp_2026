# Nazov projektu: Testovaci volebny system PQKryvos
# ----------------------------------------------------------------------
# Subor: deps/project/cmake/triplets/x64-mingw-dynamic.cmake
# Verzia: 0.1.0
# Datum: 13.11.2026
# Autor: Kamil Berecky (autor projektu); Codex (implementacne upravy)
# Popis: Vcpkg triplet pre 64-bitove Windows kniznice MinGW.
# Vyuzite zdroje: https://github.com/microsoft/vcpkg
# Podrobnosti: deps/project/docs/INSTALLATION.md

set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE dynamic)
set(VCPKG_ENV_PASSTHROUGH_UNTRACKED PATH)
set(VCPKG_CMAKE_SYSTEM_NAME MinGW)
set(VCPKG_POLICY_DLLS_WITHOUT_LIBS enabled)
