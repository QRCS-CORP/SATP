# SATP public-core assurance execution, 14 December 2026

**Source:** cumulative SATP-02A through SATP-11R and the source-only layout prepared on 14 December 2026. The public archive excludes legacy demonstration applications and all commercial SDK/ABI/bindings. The original test outputs are under `Logs/`. This is a retained historical baseline, not the revision-2 result record. See the [current public assurance catalogue](../index.json).

**QSC dependency archive:** `QSC(20261213-014741).zip` SHA-256 `680a501706530abba7e38fe1d134d4ae870d9ce4d580cb9232249448bf0bf48d`. QSC is external and is not redistributed.

| Profile / configuration | Native | Core checked-frame | QSC-pinned RCS vectors | OpenSSL AES-GCM comparison | CTest result |
|---|---|---|---|---|---|
| GCC x86-64 Release RCS | PASS | PASS | PASS | PASS | 4/4 |
| GCC x86-64 Release AES-GCM | PASS | PASS | PASS | PASS | 4/4 |
| Clang x86-64 ASan/UBSan RCS, leak detection | PASS | PASS | PASS | PASS | 4/4 |
| Clang x86-64 ASan/UBSan AES-GCM, leak detection | PASS | PASS | PASS | PASS | 4/4 |
| GCC native IPv4/IPv6 live RCS | Native live PASS | n/a | n/a | n/a | 1/1 |
| GCC native IPv4/IPv6 live AES-GCM | Native live PASS | n/a | n/a | n/a | 1/1 |

**Total:** 18/18 registered CTest target executions PASS. The native suite exercises twelve named functions, the core assurance suite five, the RCS-vector suite three, and the OpenSSL test three; registered-target counts must not be confused with individually named checks. Both live tests were opt-in on isolated loopback.

No errors or leaks were reported by the two executed Clang sanitizer configurations. This does not establish full vulnerability absence, side-channel safety, Windows/ARM64 qualification, or production rollback-resistant state. The original publication's standalone SDK hardware and policy coverage is **not** part of the public core tests. This record is not a cryptographic certification.
