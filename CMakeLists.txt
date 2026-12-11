cmake_minimum_required(VERSION 3.15)
project(checkcp VERSION 1.0.0 LANGUAGES CXX)

# Default to an optimised build: _FORTIFY_SOURCE only takes effect with optimisation.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# -DCHECKCP_STATIC=ON links a fully static binary (Linux only): no shared
# libraries are needed at run time. It is still a PIE (-static-pie), so ASLR
# applies. Needs static OpenSSL, libc and libstdc++ (see README).
option(CHECKCP_STATIC "Link a fully static executable" OFF)
if(CHECKCP_STATIC)
    if(APPLE)
        message(FATAL_ERROR "CHECKCP_STATIC is not supported on macOS, which has no static system libraries")
    endif()
    set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()

# Position-independent executable, so ASLR applies to the program itself.
# A static build links with -static-pie instead (below): check_pie_supported()
# would make CMake add -pie after it, and the later flag wins.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CHECKCP_STATIC)
    include(CheckPIESupported)
    check_pie_supported()
endif()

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

if(CHECKCP_STATIC)
    target_link_options(checkcp PRIVATE -static-pie)
endif()

install(TARGETS checkcp DESTINATION bin)
