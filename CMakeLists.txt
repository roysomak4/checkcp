cmake_minimum_required(VERSION 3.15)
project(checkcp VERSION 1.0.0 LANGUAGES CXX)

# Default to an optimised build: _FORTIFY_SOURCE only takes effect with optimisation.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Position-independent executable, so ASLR applies to the program itself.
include(CheckPIESupported)
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_executable(checkcp
    src/main.cpp
    src/checksum.cpp
)

target_include_directories(checkcp PRIVATE src)
target_link_libraries(checkcp PRIVATE OpenSSL::Crypto Threads::Threads)

target_compile_options(checkcp PRIVATE
    -Wall
    -Wextra
    -fstack-protector-strong
    $<$<CONFIG:Release>:-O2>
    # Bounds-checked libc calls; needs optimisation, so not in Debug builds.
    $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2>
)

# Full RELRO: read-only relocations and GOT after startup (ELF only).
if(NOT APPLE)
    target_link_options(checkcp PRIVATE -Wl,-z,relro -Wl,-z,now)
endif()

install(TARGETS checkcp DESTINATION bin)
