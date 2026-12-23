# SATP public core assurance gates

**Status:** integrated functional engineering qualification complete for the public research/evaluation core. See [QPA-SATP-04](QPA-SATP-04.md) for the exact source revision and results.

| Area | Evidence and acceptance criteria |
|---|---|
| Source and license | Core source and original QRCS-PREL notices retained; QSC pinned to an immutable revision. |
| Native API | Checked framing, credential/packet regression and local protected records passed on both cipher profiles. Legacy pointer-only APIs use the documented caller preconditions. |
| Cryptographic implementation | OpenSSL AES-GCM reference comparisons and pinned QSC RCS fixed-source vectors passed. Formal source-to-specification and target timing assessment are separate assurance activities. |
| Live communications | Earlier isolated IPv4/IPv6 loopback evidence is retained; deployment acceptance uses the exact deployment configuration in an isolated live campaign. |
| Trust and recovery | Deployment acceptance requires independently trusted monotonic state, protected key custody and verified interruption/rollback recovery. |
| Platforms | Windows/MSVC and Linux/GCC scalar RCS and AES-GCM passed hosted qualification; six Linux x64 direct scalar, AVX2-AESNI and AVX512-VAES profiles passed. ARM64, cross-host and additional target-platform qualification remain deployment work. |
| Static analysis | Updated CodeQL workflow configured for Linux, Windows and macOS and both ciphers; execution on the integrated source is outstanding. |
| Licensing | Research and evaluation under QRCS-PREL. Commercial distribution and production use require separate QRCS authorization. |
