# SATP native source distribution

The [native suite](Test/README.md#test-contract) covers credential issuance, exhaustion, record exchange and resource handling. The [live suite](Test/Live/README.md#cases) checks a client and listener on IPv4 and IPv6. Both measured ciphers passed the targeted connection and cleanup checks. The [results by discipline](../Assurance/README.md#results-by-discipline) identify which configurations ran each workload.

The [repository README](../README.md) describes the native protocol library, its research/evaluation license, build and assurance evidence.

From the repository root, either configure `cmake -S .` or use the standalone `cmake -S Source` entry. Both register the native and public assurance suites. Supply `QSC_ROOT` pointing to the pinned QSC native directory containing `qsccommon.h`. Select RCS or AES-GCM with `SATP_CIPHER`; use a distinct build directory for each profile and ISA.

The Visual Studio 2022 solution is `Source/SATP.sln`; use a sibling QSC checkout under `../QSC/Source/QSC` and set `SATPCipher=RCS` or `SATPCipher=AES-GCM` when invoking MSBuild. See the [test guide](Test/README.md) and [license](License.txt).
