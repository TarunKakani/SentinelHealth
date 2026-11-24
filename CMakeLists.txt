cmake_minimum_required(VERSION 3.21)

# Pick up vcpkg automatically when VCPKG_ROOT is set and no toolchain was given.
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{VCPKG_ROOT})
  set(CMAKE_TOOLCHAIN_FILE "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" CACHE STRING "")
endif()

project(SentinelHealth VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# --- Dependencies (vcpkg manifest: vcpkg.json) ------------------------------
find_package(Crow CONFIG REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(liboqs CONFIG REQUIRED)
find_package(unofficial-nayuki-qr-code-generator CONFIG REQUIRED)
find_package(ggml CONFIG REQUIRED)
find_package(llama CONFIG REQUIRED)

# liboqs-cpp is the official header-only C++ wrapper for liboqs. It is not in
# the vcpkg registry, so it is fetched at a pinned commit.
include(FetchContent)
FetchContent_Declare(liboqs_cpp
  GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs-cpp.git
  GIT_TAG        2d5703f5028e55a777caf68ebab32b8c5475f3a7
  SOURCE_SUBDIR  do-not-add-subdirectory)
FetchContent_MakeAvailable(liboqs_cpp)

# --- Core library: crypto, storage, sessions, vault logic --------------------
add_library(sentinel_core
  src/crypto.cpp
  src/protocol.cpp
  src/clinic_authority.cpp
  src/storage.cpp
  src/session.cpp
  src/vault.cpp
  src/prescriptions.cpp
  src/attack_lab.cpp
  src/benchmark.cpp
  src/llm.cpp
  src/assistant.cpp)
target_include_directories(sentinel_core
  PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${liboqs_cpp_SOURCE_DIR}/include)
# llama.cpp (local LLM inference, Metal on Apple silicon) powers the assistant.
# Crow is header-only; the core uses only its JSON parser.
target_link_libraries(sentinel_core
  PUBLIC  unofficial-sodium::sodium
  PRIVATE unofficial::sqlite3::sqlite3 OQS::oqs
          unofficial::nayuki-qr-code-generator::nayuki-qr-code-generator
          llama ggml::all Crow::Crow)
target_compile_definitions(sentinel_core PRIVATE LIBOQS_CPP_VERSION="0.12.0")
target_compile_options(sentinel_core PRIVATE -Wall -Wextra -Wpedantic)

# --- Web server ---------------------------------------------------------------
add_executable(sentinelhealth-server src/main.cpp)
target_link_libraries(sentinelhealth-server PRIVATE sentinel_core Crow::Crow)
target_compile_definitions(sentinelhealth-server PRIVATE
  SENTINEL_DEFAULT_WEB_DIR="${CMAKE_CURRENT_SOURCE_DIR}/web"
  SENTINEL_DEFAULT_MODEL_DIR="${CMAKE_CURRENT_SOURCE_DIR}/models")
target_compile_options(sentinelhealth-server PRIVATE -Wall -Wextra)

# --- Tests --------------------------------------------------------------------
enable_testing()
add_executable(sentinel-tests tests/test_main.cpp)
target_link_libraries(sentinel-tests PRIVATE sentinel_core)
add_test(NAME sentinel-tests COMMAND sentinel-tests)
