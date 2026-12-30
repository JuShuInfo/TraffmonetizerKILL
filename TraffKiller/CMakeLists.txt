cmake_minimum_required(VERSION 3.20)
project(TraffKiller VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT MSVC)
    message(FATAL_ERROR "Contract round 32: MSVC required")
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} /c65001")
add_compile_options(/utf-8 /W3 /permissive-)
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX
    _WIN32_WINNT=0x0601 NTDDI_VERSION=0x06010000)

set(TK_SOURCES
    src/gui/mainwindow.cpp
    src/core/scanner.cpp
    src/detection/process.cpp
    src/detection/file.cpp
    src/detection/registry.cpp
    src/detection/persistence.cpp
    src/detection/network.cpp
    src/scoring/scoring.cpp
    src/cleanup/cleanup.cpp
    src/report/report.cpp
    src/rules/rules.cpp
    src/platform/platform.cpp
    src/utils/util.cpp
)

add_library(tk_core STATIC ${TK_SOURCES})
target_include_directories(tk_core PUBLIC src)
target_link_libraries(tk_core PUBLIC
    advapi32 ole32 oleaut32 iphlpapi bcrypt rstrtmgr taskschd comctl32 shell32 shlwapi version userenv wintrust crypt32 ws2_32)

add_executable(TraffKiller WIN32 src/app/main.cpp src/app/app.rc)
target_link_libraries(TraffKiller PRIVATE tk_core)
target_link_options(TraffKiller PRIVATE /MANIFEST:NO)
set_target_properties(TraffKiller PROPERTIES OUTPUT_NAME "TraffKiller_x64")

add_executable(TraffKillerTests src/tests/test_core.cpp)
target_link_libraries(TraffKillerTests PRIVATE tk_core)