# SATP live session checks on Linux

**SATP-03B · IPv4 and IPv6 loopback**

A parent and child process take the two endpoint roles. The test checks credential issuance, application admission, the exact binary reply and cooperative shutdown. One payload includes a zero byte and the other reaches the selected profile’s maximum size.

The [14 December results](../../../Assurance/Evidence/RESULTS.md) show one passing live target per cipher. Each target covers both address families. Those runs used the same native implementation on both sides. The [later independent-client checks](../../../Assurance/README.md#interoperability-and-platform-limits) used a different client implementation and have a separate scope.

The original independent CMake project combined the SATP-03 suite with the Linux supervisor on the cumulative SATP-02F source. Its process controls use `fork`, `waitpid` and a parent-death signal. The live executable is Linux-specific.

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

Repeat in a separate build directory with `SATP_CIPHER=AES-GCM`. The existing SATPTest CMake settings also support GCC AVX2-AESNI and Clang scalar on an appropriate host. The six direct native functional profiles include AVX512/VAES under both ciphers. This separate live-suite acceptance requires its own executed profile evidence. Use the established scalar or live-qualified AVX2 evaluation configuration for normal live regression work.

## Cases

| Identifier | Native scenario |
|---|---|
| SATP03B-01 | IPv4 local session, fresh credential issuance, SCB application admission, binary and profile-maximum protected echo, client close, cooperative listener return |
| SATP03B-02 | Same ordinary workflow over IPv6 |

The independent runner invokes these two named groups explicitly and sequentially. Each successful group requires two exact echoed payloads (8 bytes including a zero byte, then the configured maximum), successful native return statuses, and normal child exit. The native SATP-03 tests are retained as a second CTest entry. This is live agreement of the same native implementation on both sides, not independent interoperability or cryptographic known-answer validation.

## Limitations

The [integrated native qualification](../../../Assurance/QPA-SATP-04.md) covers other Windows and Linux workloads. The [four revision-2 native jobs](../../../Assurance/index.json) also exercised IPv4 and IPv6 with each cipher under separate runtime and thread instrumentation. The original sanitizer runs covered both processes. The child exits through `_exit`.

This supervisor supplies Linux loopback evidence. Separate tests address session overlap, failure handling and shutdown. A deployment needs its own evidence for host boundaries and the listener environment.

## SATP-03C — SIMD-alignment coverage

The native client and listener now allocate connection-state objects with QSC
SIMD-aligned allocation. The live test rejects a misaligned connection pointer
before attempting a protected echo. A separately named native regression group
checks both slots of the native connection pool. The SATP-03B archive retains the original live-suite execution records.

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
provided. The live results cover the executed Linux loopback profiles.
