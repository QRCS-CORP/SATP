cmake_minimum_required(VERSION 3.20)
project(SATPLiveTest LANGUAGES C)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "SATP-03B live test supervisor requires Linux; use the existing native test project on other systems")
endif()

# Native server binds its existing wildcard address and fixed port. Never run live tests implicitly.
option(SATP_ENABLE_LIVE_TESTS "Explicitly enable disposable live sessions on an isolated test host" OFF)
include(CTest)
add_subdirectory("${CMAKE_CURRENT_LIST_DIR}/.." "${CMAKE_CURRENT_BINARY_DIR}/native")
add_executable(SATPLiveTest satplivetest.c)
set_target_properties(SATPLiveTest PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES)
target_link_libraries(SATPLiveTest PRIVATE satp_test_native)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(SATPLiveTest PRIVATE -Wall -Wextra)
endif()

if(BUILD_TESTING AND SATP_ENABLE_LIVE_TESTS)
    add_test(NAME satp_live COMMAND "$<TARGET_FILE:SATPLiveTest>")
    set_tests_properties(satp_live PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
endif()
