# SATPTest — Native regression suite (SATP-03)

This native Visual Studio and independent CMake/CTest project exercises the cumulative SATP-02F native implementation with the QSC source supplied as `QSC(20261213-014741).zip`. Apply SATP-02A through SATP-02F before using this project. It is a research/evaluation regression project, not a commercial release or a protocol security certification.

## Layout and prerequisites

Extract the changed-files archive into the SATP solution root, leaving `Test/` beside `SATP/`. The Visual Studio integration overlay adds `SATPTest` to `SATP.sln`. The standalone CMake build remains available. `QSC_ROOT` must name the native QSC source directory containing `qsccommon.h` (not its parent directory). It is never downloaded or edited by the build. `SATP_ROOT` defaults to the sibling `SATP/` directory. CMake 3.20 or later and a C11 compiler are required. The test build compiles a fixed list of 28 QSC dependency modules, not the complete QSC library or its wrappers.

Pinned QSC archive SHA-256: `680a501706530abba7e38fe1d134d4ae870d9ce4d580cb9232249448bf0bf48d`.

## Linux, GCC, scalar

From the SATP solution root, where QSC is a sibling project:

```sh
cmake -S SATPTest -B build/satptest-rcs -DQSC_ROOT=../QSC/QSC -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE=Release -DSATP_CIPHER=RCS -DSATP_ISA=SCALAR
cmake --build build/satptest-rcs --parallel
ctest --test-dir build/satptest-rcs -V --output-on-failure

cmake -S SATPTest -B build/satptest-gcm -DQSC_ROOT=../QSC/QSC -DCMAKE_C_COMPILER=gcc -DCMAKE_BUILD_TYPE=Release -DSATP_CIPHER=AES-GCM -DSATP_ISA=SCALAR
cmake --build build/satptest-gcm --parallel
ctest --test-dir build/satptest-gcm -V --output-on-failure
```

Use absolute paths for `QSC_ROOT` if the source tree is laid out differently. Use a distinct build directory for every compiler, ISA and cipher selection. Clang scalar is supported by the tested build recipe; specify `-DCMAKE_C_COMPILER=clang`. To reproduce the executed GCC accelerated configurations, specify `-DSATP_ISA=AVX2-AESNI` on an x86-64 host with AVX2, AES-NI, PCLMULQDQ and BMI2 support. Check host capabilities before running; this build has no runtime ISA dispatch.

## Windows / Visual Studio 2022 (native solution)

Open `SATP.sln`, select Debug or Release and x64 or x86, and set `SATPTest` as the startup project. Build the solution and press F5 (or Ctrl+F5). The native project references the existing SATP and sibling QSC static library projects, using their matching configuration. It does not build separate copies of either library. The existing default cipher configuration is inherited from the SATP headers. If selecting an alternate cipher or ISA through preprocessor or compiler settings, keep the test project and all linked libraries consistent; alternatively use the independent CMake configurations below.

The project debugger runs with the executable output directory as its working directory and supplies a disposable `satptest-diagnostic.log` filename plus `--interactive`. The test refuses to overwrite an existing diagnostic file; inspect or relocate a retained test file before rerunning. To execute noninteractively, invoke `SATPTest.exe` with a fresh diagnostic filename in a pre-created private disposable directory and omit `--interactive`. No post-build test is run automatically. The legacy solution ARM configurations map the existing SATP library to x64, so the new test project is excluded from ARM solution builds until that configuration is reconciled separately.

The native Visual Studio project has been structurally checked, but has not been built or run with MSVC.

## Windows / Visual Studio (independent CMake recipe, not executed)

From the solution root in a developer PowerShell, with the installed VS 2022 generator:

```powershell
cmake -S SATPTest -B build/satptest-vs-rcs -G "Visual Studio 17 2022" -A x64 -DQSC_ROOT="../QSC/QSC" -DSATP_CIPHER=RCS -DSATP_ISA=SCALAR
cmake --build build/satptest-vs-rcs --config Release
ctest --test-dir build/satptest-vs-rcs -C Release -V --output-on-failure
```

The generated solution is independent of the production solution. Repeat using a separate build directory and `SATP_CIPHER=AES-GCM`. Windows/MSVC build, linker and runtime qualification remain open; these instructions are not evidence of a Windows pass.

## Sanitizer recipe (Clang on Linux)

```sh
cmake -S SATPTest -B build/satptest-san-rcs -DQSC_ROOT=../QSC/QSC -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=Debug -DSATP_CIPHER=RCS -DSATP_ISA=SCALAR '-DCMAKE_C_FLAGS=-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all'
cmake --build build/satptest-san-rcs --parallel
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/satptest-san-rcs -V --output-on-failure
```

Repeat with an independent build directory and `SATP_CIPHER=AES-GCM`.

## Test contract

Every group is a separately named C function with a direct, sequential invocation and a unique diagnostic. The runner returns nonzero if any group fails. CTest creates an isolated diagnostic workspace under its own build directory, deletes it on success, and retains it on test failure. Tests must not be run with production credentials or an existing log filename. Normal CI runs never wait for input. Manual invocation takes a new diagnostic filename in a pre-created private disposable directory, followed by optional `--interactive` to enable the close prompt.

| ID | Coverage | Fixture |
|---|---|---|
| 01 | Native profile and serialized format dimensions | Fixed baseline constants |
| 02 | Header bytes, packet and body round trip | Fixed public encoding fixture |
| 03 | Master/server issuance and record serialization | Fresh disposable credentials |
| 04 | Device issuance, record agreement, complete 1,024-key consumption and exhaustion | Fresh disposable credentials |
| 05 | UTC credential validity | Current local clock |
| 06 | Passphrase and SCB verifier agreement | Fresh disposable passphrase |
| 07 | Three successive protected records, including profile maximum | Fixed public test key, nonce and payload pattern |
| 08 | Pool allocation, ownership release and reinitialization | Local pool; no sockets |
| 09 | Logger write/read/reset/disposal and cleanup | Disposable file |
| 10 | Empty input and unopened local channel status | Local API state |
| 11 | Disabled logger and repeatable disposal | Local diagnostic state |
| 12 | Native connection-pool SIMD alignment | Two disposable pool slots; ISA-specific alignment |

The protected record group is an agreement test using the actual native implementation on both sides. It is not independent cryptographic validation, a KAT or a handshake test. Credential consumption is in memory; it does not prove durable state or anti-rollback properties. Allocation failures encountered by the test are reported; injection coverage is not claimed. Live IPv4/IPv6 establishment and application admission, active shutdown, concurrency, cross-host operation, fault injection, extended parser qualification, independent reference vectors, Windows/MSVC, ARM64 and AVX512 remain open. The native specification and formal analysis were unavailable for normative reconciliation. The test integration does not modify production sources, existing project settings or dependency files; only the solution membership, test project files and this README are updated.

## SATP-03C — AVX512 alignment regression

The added SATP03-12 test verifies the listener pool respects QSC SIMD alignment.
Native client allocations and server pool allocations use `qsc_memutils_aligned_alloc`
and the matching `qsc_memutils_aligned_free` in the owning source modules; test and production
configurations must use the same QSC ISA profile. The independent live suite also checks
client and server callback connection alignment before sending a protected record.
Qualification evidence for the AVX512 configuration is distributed separately.

The AVX512/VAES requalification uses the independent `Test/Live` CMake
project and its explicit engineering compiler flags; see `Live/README.md`.
The new SATP03-12 alignment test is included automatically by the existing
Visual Studio and CMake test executables without project-file changes.
