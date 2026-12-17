cmake_minimum_required(VERSION 3.16)
project(fileshare VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(FILESHARE_STATIC "Build standalone CLI binary with no external shared library dependencies" ON)
option(FILESHARE_FULLY_STATIC "Link libc statically for CLI binary (-static)" ON)
option(FILESHARE_BUILD_GUI "Build Qt5 desktop GUI (fileshare-gui)" ON)
option(FILESHARE_BUILD_TESTS "Build unit tests" ON)

add_library(fileshare_core STATIC
    src/crypto.cpp
    src/net_ifaces.cpp
    src/discovery.cpp
    src/transfer.cpp
)

target_include_directories(fileshare_core PUBLIC
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/asio
)

target_compile_definitions(fileshare_core PUBLIC
    ASIO_STANDALONE
    ASIO_NO_DEPRECATED
)

target_compile_options(fileshare_core PUBLIC
    -Wall -Wextra -Wpedantic
    $<$<CONFIG:Release>:-O3>
)

find_package(Threads REQUIRED)
target_link_libraries(fileshare_core PUBLIC Threads::Threads)

# Standalone CLI executable
add_executable(fileshare src/main.cpp)
target_link_libraries(fileshare PRIVATE fileshare_core)

if(FILESHARE_STATIC)
    if(FILESHARE_FULLY_STATIC)
        target_link_options(fileshare PRIVATE -static)
    else()
        target_link_options(fileshare PRIVATE -static-libstdc++ -static-libgcc)
    endif()
endif()

# Optional Qt5 desktop GUI executable (used to build the portable AppImage)
if(FILESHARE_BUILD_GUI)
    find_package(Qt5 COMPONENTS Widgets QUIET)
    if(Qt5Widgets_FOUND)
        set(CMAKE_AUTOMOC ON)
        add_executable(fileshare-gui
            src/gui/main_gui.cpp
            src/gui/mainwindow.cpp
            src/gui/mainwindow.hpp
        )
        target_link_libraries(fileshare-gui PRIVATE
            fileshare_core
            Qt5::Widgets
        )
        message(STATUS "Qt5Widgets found: building fileshare-gui")
    else()
        message(STATUS "Qt5Widgets not found: skipping fileshare-gui (CLI will still build)")
    endif()
endif()

if(FILESHARE_BUILD_TESTS)
    enable_testing()
    add_executable(unit_tests tests/unit_tests.cpp)
    target_link_libraries(unit_tests PRIVATE fileshare_core)
    add_test(NAME unit_tests COMMAND unit_tests)
endif()
