# SATP-03B — Linux native live regression

This optional independent CMake project builds the unchanged SATP-03 regression suite and a Linux native live-session test against the cumulative SATP-02F source and the pinned QSC dependency. The existing Visual Studio solution and SATPTest project are not modified. The live supervisor uses Linux process ownership APIs (`fork`, `waitpid`, and a parent-death signal); it is not a Windows test executable.

## Scope and safe execution

Use only an isolated evaluation host with the native SATP port available and no production credentials or peers. The client uses only the IPv4/IPv6 loopback addresses. The unchanged native listener binds its standard wildcard address and fixed port, so run this suite only in a private test environment. Do not run multiple instances or other SATP listeners concurrently. The live test is disabled by default and requires explicit CMake opt-in. CTest serializes the live test within its build and enforces a 30-second process timeout. Test-generated credentials stay in memory; filesystem diagnostics are disabled. The parent and child are separate processes, consistent with the documented native ownership restrictions. Child shutdown is cooperative on the successful path; forced child cleanup is a test failure. The listener startup allowance is one second, not an application readiness contract or a shutdown latency guarantee.

## Build and run (Linux)

From the repository's `Source/` directory, substitute the actual absolute directory containing `qsccommon.h`:

```sh
cmake -S Test/Live -B build/satplive-rcs \
  -DQSC_ROOT=/absolute/path/to/QSC/Source/QSC \
  -DCMAKE_BUILD_TYPE=Release -DSATP_CIPHER=RCS \
  -DSATP_ISA=SCALAR -DSATP_ENABLE_LIVE_TESTS=ON
cmake --build build/satplive-rcs --parallel
ctest --test-dir build/satplive-rcs -V --output-on-failure
```

Repeat in a separate build directory with `SATP_CIPHER=AES-GCM`. The existing SATPTest CMake settings also support GCC AVX2-AESNI and Clang scalar on an appropriate host. The additional AVX512/VAES engineering configurations were evaluated during SATP-03B using explicit compiler options, not a new supported production profile. RCS AVX512 did not pass live qualification and must remain unqualified until reviewed and corrected. Use the established scalar or qualified AVX2 evaluation configuration for normal regression work.

## Cases

| Identifier | Native scenario |
|---|---|
| SATP03B-01 | IPv4 local session, fresh credential issuance, SCB application admission, binary and profile-maximum protected echo, client close, cooperative listener return |
| SATP03B-02 | Same ordinary workflow over IPv6 |

The independent runner invokes these two named groups explicitly and sequentially. Each successful group requires two exact echoed payloads (8 bytes including a zero byte, then the configured maximum), successful native return statuses, and normal child exit. The native SATP-03 tests are retained as a second CTest entry. This is live agreement of the same native implementation on both sides, not independent interoperability or cryptographic known-answer validation.

## Limitations

Windows/MSVC, Windows live supervision, ARM64, cross-host/cross-implementation interoperability, simultaneous authenticated clients, server-initiated shutdown while a client is still active, interrupted provisioning, transport fault injection and extended concurrency qualification remain open. The sanitizer runs exercise ASan/UBSan in both processes; the child uses `_exit`, so child-side LeakSanitizer exit reporting is not asserted. Normative specification and formal analysis reconciliation remain open. No production source, existing build configuration, test expectation, wire format, or dependency source has been changed.

## SATP-03C — SIMD-alignment coverage

The native client and listener now allocate connection-state objects with QSC
SIMD-aligned allocation. The live test rejects a misaligned connection pointer
before attempting a protected echo. A separately named native regression group
checks both slots of the native connection pool. The previous AVX512 RCS failure
remains documented in SATP-03B evidence.

### Reproducing the AVX512/VAES engineering configuration (Linux)

The ISA options below require a host that supports AVX512F/BW/DQ/VL, VAES,
AVX2, AES-NI, PCLMUL and BMI2. They are explicit engineering compiler
flags rather than a new production ISA selection. `QSC_ROOT` must identify
the directory containing `qsccommon.h` in the pinned QSC archive.
Run only on an isolated host with the native SATP port available.

```sh
cmake -S Test/Live -B build/satp-avx512-rcs \
  -DQSC_ROOT=/absolute/path/to/QSC \
  -DCMAKE_C_COMPILER=gcc \
  -DCMAKE_BUILD_TYPE=Release \
  -DSATP_CIPHER=RCS -DSATP_ISA=AVX2-AESNI \
  -DSATP_ENABLE_LIVE_TESTS=ON \
  '-DCMAKE_C_FLAGS=-mavx512f -mavx512bw -mavx512dq -mavx512vl -mvaes -mvpclmulqdq'
cmake --build build/satp-avx512-rcs --parallel
ctest --test-dir build/satp-avx512-rcs -V --output-on-failure
```

Repeat in separate build directories with `SATP_CIPHER=AES-GCM` and/or
`CMAKE_C_COMPILER=clang`, preserving the same ISA options. The qualifying
build must compile SATP and QSC consistently; no runtime CPU dispatch is
provided. The results do not imply Windows/MSVC or cross-host qualification.
