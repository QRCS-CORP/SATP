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
| `Assurance/` | Public assurance runbooks, execution evidence and explicit limitations. |
| `License.txt` | QRCS-PREL 1.0 (evaluation only; no commercial/production rights). |

The native protocol `Source/SATP/client.c` and `Source/SATP/server.c` remain part of the library. The excluded `Source/Client/appclt.c` and `Source/Server/appsrv.c` were **interactive demonstration applications**, not the protocol implementation.

## Build and test

Supply the **external pinned QSC source** containing `qsccommon.h`. Do not mix QSC versions or ISA/profile settings within a build.

```sh
cmake -S . -B build/rcs -G Ninja -DQSC_ROOT=/absolute/path/to/QSC -DSATP_CIPHER=RCS -DCMAKE_BUILD_TYPE=Release
cmake --build build/rcs --parallel
ctest --test-dir build/rcs --output-on-failure --no-tests=error
```

Build the alternate protocol profile in a separate directory with `-DSATP_CIPHER=AES-GCM`. The default is RCS. For AVX2-AESNI, set `-DSATP_ISA=AVX2-AESNI` on a compatible host. Windows users may open `Source/SATP.sln` with QSC as a sibling project, or configure the CMake build with Visual Studio 2022. See [Assurance](Assurance/README.md) for executed tests and reproduction instructions.

Current local qualification of this public snapshot: GCC Release RCS and AES-GCM plus Clang ASan/UBSan RCS and AES-GCM passed four registered native/core-assurance targets each (16/16 target executions), **not** an exhaustive protocol security assessment. Historical native and live results are recorded separately.

## Security and operating boundaries

- Device credentials contain 1,024 consumable leaves. Operational rollback protection requires an independently protected, monotonic counter and secure storage outside the public core.
- Credential lifetime, provisioning, compromise scope and key erasure are deployment-dependent. Do not interpret single-use leaves as unconditional perfect forward secrecy.
- SATP channel establishment and application authorization are distinct.
- RCS and AES-GCM are compile-time wire profiles; the peers must agree on the profile.
- The optional live loopback test binds the protocol's fixed listener port and is disabled by default. Run only on a disposable isolated host.
- No hardware protection, production service, installer, independent RCS security certification, or commercially licensed SDK is included.

The [implementation conformance addendum](Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) identifies differences between the original papers and the current source. Historic documentation should not be interpreted as an independently validated proof of all present profiles. See the [assurance release gates](Assurance/RELEASE_GATES.md).

## Licensing

This public source is released under the repository-authorized **QRCS Public Research and Evaluation License (QRCS-PREL)** in [License.txt](License.txt). Commercial use requires a separate written QRCS license. The private SATPE SDK, wrappers, provisioning modules and commercial evidence are not part of this public distribution.

Technical inquiries: https://qrcscorp.ca/.
