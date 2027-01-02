# SATP native core results · 14 December 2026

**All 18 registered CTest targets passed.** This earlier Linux evaluation checked whether the native endpoints could exchange protected data, the decoder handled frame boundaries and the bundled comparisons produced the expected values. The opt-in live tests used isolated loopback.

The source combined SATP-02A through SATP-11R in the 14 December source layout. It excluded legacy demonstration applications and commercial interfaces. These [original logs](Logs/) predate handshake revision 2. The [current assessment](../README.md) identifies the later measurements.

**QSC dependency archive:** `QSC(20261213-014741).zip` SHA-256 `680a501706530abba7e38fe1d134d4ae870d9ce4d580cb9232249448bf0bf48d`. QSC is external and is not redistributed.

| Profile / configuration | Native | Core checked-frame | QSC-pinned RCS vectors | OpenSSL AES-GCM comparison | CTest result |
|---|---|---|---|---|---|
| GCC x86-64 Release RCS | PASS | PASS | PASS | PASS | 4/4 |
| GCC x86-64 Release AES-GCM | PASS | PASS | PASS | PASS | 4/4 |
| Clang x86-64 ASan/UBSan RCS, leak detection | PASS | PASS | PASS | PASS | 4/4 |
| Clang x86-64 ASan/UBSan AES-GCM, leak detection | PASS | PASS | PASS | PASS | 4/4 |
| GCC native IPv4/IPv6 live RCS | Native live PASS | n/a | n/a | n/a | 1/1 |
| GCC native IPv4/IPv6 live AES-GCM | Native live PASS | n/a | n/a | n/a | 1/1 |

## Interpretation

Each of four non-network configurations ran four targets. The native target contains twelve named checks, the checked-frame target five, and each reference target three. The [RCS live log](Logs/GCC-Live-RCS/ctest.log) and [AES-GCM live log](Logs/GCC-Live-AES-GCM/ctest.log) each add one target covering the two address families. The total is sixteen non-network and two live target executions.

The two instrumented Clang builds reported no errors or leaks in these workloads. The RCS comparison used fixed answers from QSC. The AES-GCM comparison used OpenSSL EVP. The results apply to these Linux builds and leave target timing, other platforms and persistent credential recovery outside this historical assessment.
