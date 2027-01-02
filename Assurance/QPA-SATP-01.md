# SATP direct native qualification

**QPA-SATP-01 · 22 December 2026 · Six Linux x64 configurations passed**

The direct builds checked whether the same protocol behavior survived a change of cipher or CPU instructions. Each build issued disposable credentials, processed records, checked frame handling and compared outputs with fixed RCS answers and OpenSSL AES-GCM. The [native guide](../Source/Test/README.md#test-contract) describes the twelve native cases.

The review used SATP `7ea64f8cd998ace074e22c079fb8cf963dde86b5` and QSC `4889ff080750cbbe490b18253040201a38863736`. The common native files matched the companion implementation. These checks predate revision 2.

| Local GCC 14.2.0 Linux x64 profile | Native | Public core | RCS vectors | OpenSSL reference |
|---|---:|---:|---:|---:|
| Scalar RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| Scalar AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX2-AESNI RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX2-AESNI AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX512-VAES RCS | 12/12 | 5/5 | 3/3 | 3/3 |
| AVX512-VAES AES-GCM | 12/12 | 5/5 | 3/3 | 3/3 |

## Conclusion

Each row contains 23 passing groups. Across two cipher choices and three CPU configurations the same groups ran 138 times. These direct builds used no network. They establish the behavior of the selected modules and compile definitions. The [integrated qualification](QPA-SATP-04.md) separately checks both CMake entry points, the Visual Studio profiles, nonempty test registration and evidence capture. The [current decision](RELEASE_GATES.md) covers the later campaign.
