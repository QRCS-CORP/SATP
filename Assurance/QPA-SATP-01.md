# QPA-SATP-01 — Engineering repair qualification

22 December 2026. Verified live baseline: SATP `7ea64f8cd998ace074e22c079fb8cf963dde86b5`. External QSC: `4889ff080750cbbe490b18253040201a38863736` (unchanged pinned dependency).

The current public source contains the public native regression, public-core assurance, RCS source-vector and OpenSSL AES-GCM reference tests. All common native protocol sources match the private baseline byte-for-byte. No protocol code or notices changed.

| Local GCC 14.2.0 Linux x64 profile | Native | Public core | RCS vectors | OpenSSL reference |
|---|---:|---:|---:|---:|
| Scalar RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| Scalar AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX2-AESNI RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX2-AESNI AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX512-VAES RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX512-VAES AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |

Direct compilation and execution used the unchanged native core and pinned dependency modules with the selected cipher and ISA compile definitions. The repository-root and Source CMake entry points and Visual Studio profile property passed hosted qualification. The public build workflow requires a nonempty CTest suite and captures CTest XML independently of test status. The [integrated qualification record](QPA-SATP-04.md) provides the hosted run identities and CodeQL workflow execution status. This local campaign exercised direct non-network regression.
