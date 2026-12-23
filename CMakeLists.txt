cmake_minimum_required(VERSION 3.20)
project(SATP_Public LANGUAGES C)

# QSC remains an external, pinned source dependency; no network fetch.
set(QSC_ROOT "" CACHE PATH "Pinned QSC directory containing qsccommon.h")
set(SATP_CIPHER "RCS" CACHE STRING "RCS or AES-GCM")
set(SATP_ISA "SCALAR" CACHE STRING "SCALAR, AVX2-AESNI or AVX512-VAES")
set_property(CACHE SATP_CIPHER PROPERTY STRINGS RCS AES-GCM)
set_property(CACHE SATP_ISA PROPERTY STRINGS SCALAR AVX2-AESNI AVX512-VAES)

include(CTest)
add_subdirectory(Source/Test)
set_target_properties(satp_test_native PROPERTIES OUTPUT_NAME satp)
add_library(satp ALIAS satp_test_native)
add_subdirectory(Source/Assurance)
