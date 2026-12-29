# SATP | Symmetric Authenticated Tunneling Protocol

**Public protocol library and research/evaluation qualification.** This repository is the public SATP proof-of-concept distribution. The private commercial SATPE SDK is maintained separately.

SATP uses pre-provisioned symmetric credentials for authenticated encrypted sessions. The native library includes the client and server **protocol functions**, key establishment, packet handling, connection management and logging; it does **not** include interactive Client/Server demonstration applications, commercial credential storage providers, a stable foreign-language ABI or SDK wrappers.

## Repository layout

| Path | Purpose |
|---|---|
| `Source/SATP/` | Native SATP core C library (including client/server protocol functions). |
| `Source/Test/` | Native regression harness and optional live loopback suite. |
| `Source/Assurance/` | Core-only framing, RCS source-vector and optional independent AES-GCM reference checks. |
| `Source/SATP.sln` | Visual Studio solution with SATP library, SATPTest and external QSC only. |
| `Documentation/` | Technical specification, summary, integration document, formal-analysis manuscript and current implementation addendum. |
| `Assurance/` | Public assurance runbooks, execution evidence and deployment acceptance criteria. |
| `License.txt` | QRCS-PREL 1.0 (evaluation only; no commercial/production rights). |

The native protocol `Source/SATP/client.c` and `Source/SATP/server.c` remain part of the library. The excluded `Source/Client/appclt.c` and `Source/Server/appsrv.c` were **interactive demonstration applications**, not the protocol implementation.

## Build and test

Supply the **external pinned QSC source** containing `qsccommon.h`, revision [`4889ff0`](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) used by the public hosted qualification. Do not mix QSC versions or ISA/profile settings within a build.

```sh
cmake -S . -B build/rcs -G Ninja -DQSC_ROOT=/absolute/path/to/QSC/Source/QSC -DSATP_CIPHER=RCS -DCMAKE_BUILD_TYPE=Release
cmake --build build/rcs --parallel
ctest --test-dir build/rcs --output-on-failure --no-tests=error
```

Build the alternate protocol profile in a separate directory with `-DSATP_CIPHER=AES-GCM`. The default is RCS. For accelerated evaluation, select `-DSATP_ISA=AVX2-AESNI` or `-DSATP_ISA=AVX512-VAES` with a compatible x64 CPU and matching QSC settings. On Windows, the supported Visual Studio 2022 layout is a sibling QSC checkout with native sources at `../QSC/Source/QSC`. Run `msbuild Source/SATP.sln /m /p:Configuration=Release /p:Platform=x64 /p:SATPCipher=RCS` or use `/p:SATPCipher=AES-GCM`; profile-specific output is under `build/msvc/x64/Release/`. CMake also supports Windows/MSVC. For a standalone Source entry, configure with `cmake -S Source` and the same QSC and cipher arguments. See [Assurance](Assurance/README.md) for executed tests and reproduction instructions.

The earlier [integrated engineering qualification](Assurance/QPA-SATP-04.md) passed four Windows/MSVC and Linux/GCC profiles covering both ciphers, the root and standalone Source CMake test entry points, and the Windows native Visual Studio solution. Six Linux scalar and accelerated configurations passed direct native execution. See [Assurance](Assurance/README.md) for test coverage and reproduction, and the [hosted workflow](https://github.com/QRCS-CORP/SATP/actions/workflows/build.yml) for engineering build execution.

## Public assurance

The [SATP assurance review](Assurance/README.md) covers 99 native definitions, ten headers and 42 measured jobs. Both profiles passed the [targeted transport checks](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) and the [cleanup checks](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266). Both met the cumulative 95% line and 90% branch thresholds. The [catalogue](Assurance/index.json) records the revision behind each result.

Public qualification is accepted for the measured native configurations. The [acceptance decision](Assurance/RELEASE_GATES.md) documents conditional reliance on RCS-256 and SCB and the remaining deployment obligations.

## Security and operating boundaries

- Device credentials contain 1,024 consumable leaves. Operational rollback protection requires an independently protected, monotonic counter and secure storage outside the public core.
- Credential lifetime, provisioning, compromise scope and key erasure are deployment-dependent. Do not interpret single-use leaves as unconditional perfect forward secrecy.
- SATP channel establishment and application authorization are distinct.
- RCS and AES-GCM are compile-time wire profiles; both peers must use the same cipher profile and handshake revision 2. Revision 2 requires a coordinated endpoint upgrade; no downgrade or fallback is provided.
- The optional live loopback test binds the protocol's fixed listener port and is disabled by default. Run only on a disposable isolated host.
- Protected key custody and a trusted monotonic provider are deployment integration responsibilities. The private SDK provides additional integration interfaces.

The [implementation conformance addendum](Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) maps the revised specification and formal manuscript to the current source. The [assurance release gates](Assurance/RELEASE_GATES.md) record the qualification status and deployment acceptance criteria.

## Licensing

This public source is released under the repository-authorized **QRCS Public Research and Evaluation License (QRCS-PREL)** in [License.txt](License.txt). Commercial use requires a separate written QRCS license. The private SATPE SDK, wrappers, provisioning modules and commercial evidence are not part of this public distribution.

Technical inquiries: https://qrcscorp.ca/.
