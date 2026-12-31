# SATP | Symmetric Authenticated Tunneling Protocol

SATP is a native C library for establishing authenticated, encrypted sessions with pre-provisioned symmetric credentials. It provides the client and server protocol functions, record handling, connection management and logging.

**QRCS accepted public qualification for both measured cipher profiles on 28 December 2026 and closed the engineering audit on 30 December.** Both profiles passed the [transport regressions](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) and [automatic client cleanup checks](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266). The server stopped after a failed buffer resize, the client encoded the expected pre-session error and unsuccessful authentication ended without another record attempt.

| Native profile | Line coverage, lower bound | Branch coverage |
|---|---:|---:|
| RCS-256 | 95.04% | 90.76% |
| AES-256-GCM | 95.15% | 90.92% |

These cumulative Linux scalar results cover all six production C files. Both meet the 95% line and 90% branch targets. The [assurance review](Assurance/README.md) traces the results to 99 reviewed definitions, ten headers and 42 measured jobs. The [acceptance decision](Assurance/RELEASE_GATES.md) records the revision-2 contract and conditional reliance on RCS-256 and SCB for the measured configurations. The [evidence catalogue](Assurance/index.json) identifies the revision behind each result.

## How the tunnel works

Both peers must use handshake revision 2 and the same compile-time cipher profile. RCS is the default. AES-GCM uses a different wire profile. Upgrade both endpoints together. There is no automatic fallback.

Revision 2 binds the version, cipher, full key identity and a fresh 32-byte contribution from each peer to key derivation and confirmation. The application decides whether to admit a peer after channel confirmation.

Each device credential has 1,024 single-use leaves. Reserve each leaf before use. Protect credential storage and maintain a trusted monotonic counter independently of that storage. The application owns provisioning, restart recovery, revocation and key erasure. Protection after compromise depends on the secrets exposed and the state retained.

## Build the native library

Use CMake 3.20 or later, a C11 compiler and an external QSC checkout. The measured builds used [QSC 4889ff0](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Set `QSC_ROOT` to the directory containing `qsccommon.h`. From the repository root with Ninja installed, build the default profile as follows.

```sh
cmake -S . -B build/rcs -G Ninja -DQSC_ROOT=/absolute/path/to/QSC/Source/QSC -DSATP_CIPHER=RCS -DCMAKE_BUILD_TYPE=Release
cmake --build build/rcs --parallel
```

For AES-GCM, use `-DSATP_CIPHER=AES-GCM` and a separate directory such as `build/aes-gcm`. The standalone CMake entry point uses `-S Source`. Select `-DSATP_ISA=AVX2-AESNI` or `-DSATP_ISA=AVX512-VAES` only on compatible x64 hosts. Match the QSC revision and instruction set throughout each build.

On Windows, place the QSC checkout alongside SATP at `../QSC/Source/QSC`. From a Visual Studio 2022 developer shell, build the [native solution](Source/SATP.sln) with the following command.

```powershell
msbuild Source/SATP.sln /m /p:Configuration=Release /p:Platform=x64 /p:SATPCipher=RCS
```

Use `/p:SATPCipher=AES-GCM` for the other profile. The solution writes profile-specific output under `build/msvc/x64/Release/`. CMake also supports MSVC.

## Integration and evaluation

- Start with the [protocol summary](docs/pdf/satp_summary.pdf), [specification](docs/pdf/satp_specification.pdf) and [implementation addendum](Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md). The [formal manuscript](docs/pdf/satp_formal.pdf) addresses RCS-256.
- The [native library](Source/SATP/) exposes client and server functions for embedding in an application. The public distribution excludes interactive demonstration programs, credential storage providers and language bindings.
- The [regression guide](Source/Test/README.md) describes the native harness. For a local evaluation of the build above, the command is `ctest --test-dir build/rcs --output-on-failure --no-tests=error`. The optional [live loopback suite](Source/Test/Live/README.md) binds a fixed port and requires an isolated host.
- The [engineering build record](Assurance/QPA-SATP-04.md) covers earlier Windows and Linux configurations. See the [documentation index](Documentation/README.md) for integration material and the [assurance runbook](Assurance/Runners/README.md) for measurement methods.

## License

[QRCS Public Research and Evaluation License (QRCS-PREL) 1.0](License.txt) governs this distribution. Commercial use requires a separate written license from [QRCS Corporation](https://qrcscorp.ca/).
