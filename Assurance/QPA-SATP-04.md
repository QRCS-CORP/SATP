# QPA-SATP-04 — SATP integrated engineering qualification

22 December 2026

**Functional engineering qualification: complete.** The qualified source revision is `f226ef9500d8d7e884cdb7e24617da456b3db589`.
Pinned QSC: [`4889ff080750cbbe490b18253040201a38863736`](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736).
The repair commit was integrated into `main` by fast-forward, with the qualified tree `c0088470db329b80abdc211d44edca7fe7c4242c` intact.

## Hosted evidence

- [Repair-branch qualification](https://github.com/QRCS-CORP/SATP/actions/runs/51227138999) — four profiles passed.
- [Integrated main qualification](https://github.com/QRCS-CORP/SATP/actions/runs/51228726927) — four profiles passed.

| Environment | Cipher | Hosted job | Evidence artifact ID |
|---|---|---|---:|
| Linux / GCC | RCS | [PASS](https://github.com/QRCS-CORP/SATP/actions/runs/51228726927/job/158236506216) | 17618154671 |
| Linux / GCC | AES-GCM | [PASS](https://github.com/QRCS-CORP/SATP/actions/runs/51228726927/job/158236506427) | 17619500879 |
| Windows / MSVC | RCS | [PASS](https://github.com/QRCS-CORP/SATP/actions/runs/51228726927/job/158236506565) | 17619093704 |
| Windows / MSVC | AES-GCM | [PASS](https://github.com/QRCS-CORP/SATP/actions/runs/51228726927/job/158236506563) | 17619776417 |

Source and dependency revisions, executed test steps, results and evidence upload were verified in all four integrated job logs. See the [machine-readable record](QPA-SATP-04.json).

## Qualified public core

| Test or build | Result |
|---|---|
| Repository-root CMake/CTest | 4/4 registered targets on each of four profiles |
| Standalone Source CMake/CTest | 4/4 registered targets on each of four profiles |
| Visual Studio native solution | 12/12 named native groups on each Windows cipher profile |
| Public native API, checked frames, RCS source-vector and OpenSSL AES-GCM reference tests | PASS on every hosted profile |
| Linux GCC scalar, AVX2-AESNI and AVX512-VAES with both cipher profiles | [Six profiles passed by direct compilation and execution](QPA-SATP-01.md) |

The QPA-SATP-01 corrections unify the CMake entry points, require nonempty CTest execution, isolate Visual Studio cipher builds, retain CTest evidence and pin the QSC revision. The native C protocol implementation and authorized source notices are unchanged.

## Engineering and release status

The four functional results apply to the integrated version above. The later [CodeQL run](https://github.com/QRCS-CORP/SATP/actions/runs/52147376971) completed all six Linux, macOS and Windows jobs across the two ciphers on [d800996](https://github.com/QRCS-CORP/SATP/commit/d800996). That run predates RX-TERM. The [current catalogue](index.json) distinguishes workflow completion from retained analyzer results. Refer to [Release Gates](RELEASE_GATES.md) for the applicable evidence and deployment conditions.
