# SATP · Symmetric Authenticated Tunneling Protocol

SATP lets a device and server establish an encrypted connection using credentials issued in advance. They confirm the channel before the application decides whether to admit the device. QRCS provides the native C library, record handling, connection management and logging in this repository.

**QRCS accepted both measured native profiles on 28 December 2026 and closed the engineering audit on 30 December.** The results cover RCS-256 and AES-256-GCM under the [recorded conditions](Assurance/RELEASE_GATES.md). Operators remain responsible for credential storage, recovery and access policy.

[How the tunnel works](#how-the-tunnel-works) · [Tests and results](#assurance-tests-and-results) · [Build](#build-the-native-library) · [Evidence](Assurance/README.md)

## How the tunnel works

Both peers must use handshake revision 2 and the same cipher profile selected at build time. RCS is the default. AES-GCM uses a different wire profile. Upgrade both endpoints together. There is no automatic fallback.

Revision 2 binds the version, cipher, full key identity and a fresh 32-byte contribution from each peer to key derivation and confirmation. The application decides whether to admit a peer after channel confirmation.

Each device credential has 1,024 single-use keys, called leaves. Reserve one before a connection attempt. A failed attempt still spends the reserved leaf. Protect credential storage and maintain a trusted monotonic counter independently of that storage. The application owns provisioning, restart recovery, revocation and key erasure. Protection after compromise depends on the secrets exposed and the state retained.

## Assurance tests and results

The review followed a connection from the first credential reservation through admission, protected traffic and cleanup. It distinguished a rejected packet from a session that must stop.

| Question | How the team checked it | Recorded result |
|---|---|---|
| Do both peers establish the intended session? | The revision-2 tests compared fresh server contributions and checked altered tokens, missing entropy and incomplete replies. The [symbolic models](Assurance/README.md#symbolic-evidence-and-implementation-correspondence) examined confirmation and separation between sessions. | The four targeted native jobs passed 18 group executions. The two later models verified seven and eight statements under their own assumptions. |
| What happens to invalid records? | The fixtures supplied incomplete and altered records and checked receive state and delivery. The [decoder check](Assurance/README.md#results-by-discipline) used a bounded body. | All ten fault checks passed for each cipher. The bounded checker reported zero failures in 5,637 checks. |
| Can separate sessions share a server? | An independently written client exchanged protected records with the native server. The tests paused and resumed admission while another session was active. | [Both profiles passed](Assurance/README.md#interoperability-and-platform-limits). Client and server used the same QSC primitives. |
| Does an error end the connection cleanly? | The [transport tests](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) forced a failed resize and checked the client error record. The [cleanup tests](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) interrupted authentication and writes. | Four transport and eight cleanup group executions passed. After failed authentication the client closed without another record or application callback. |

The [evidence catalogue](Assurance/index.json) covers 42 measured jobs in 11 runs. GitHub marked 40 successful. Two reporting steps failed after the fault checks passed. Reviewers recovered coverage from the original logs and compiler exports. Two host allocations stopped before compilation and are excluded.

| Linux scalar profile | Line coverage, lower bound | Branch coverage |
|---|---:|---:|
| RCS-256 | 2,225 of 2,341 (95.04%) | 786 of 866 (90.76%) |
| AES-256-GCM | 2,276 of 2,392 (95.15%) | 811 of 892 (90.92%) |

**Conclusion.** Both profiles met the 95% line and 90% branch targets across all six production C files. The [assurance assessment](Assurance/README.md) connects those cumulative measurements to the review of 99 definitions and ten headers. Acceptance retains the revision-2 contract and conditional reliance on RCS-256 and the SCB passphrase helper. Deployment and commercial interfaces have separate requirements.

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
