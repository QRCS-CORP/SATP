# SATP Assurance Evidence Status — 14 December 2026

**Status:** Development qualification record; not commercial release, certification, independent cryptographic validation, or approval for production deployment.

This public record identifies the scope of the ongoing SATP assurance campaign. The detailed SDK implementation, private credential-lifecycle integration, and full internal evidence archive are maintained separately and are not included in the public repository.

## Source and evidence

- Core native SATP regression and packet-processing assurance has been exercised against a pinned QSC source baseline in an isolated Linux x86-64 development environment.
- The recorded development work includes RCS-256 and optional AES-256-GCM profiles, negative-path tests, sanitizer builds, and local IPv4/IPv6 interoperability runs.
- AES-GCM results include comparisons with an independent OpenSSL implementation. RCS fixed-vector tests use known outputs in pinned QSC source and do **not** constitute independent third-party cryptographic validation.
- Run logs and source digests are retained with the internal, versioned evidence package. These historical results are not claims about the current public default-branch binary unless the relevant source revisions are integrated and qualified.
- A revised SATPE operational manual and Linux/Windows evidence runners have been prepared for controlled review.

## Open assurance gates

1. Independent monotonic counter and protected key-custody provider qualification on target hardware, including power-loss and rollback tests.
2. Formal SATP security review, independently reproducible RCS validation, and target-specific timing/assembly assessment.
3. Native Windows and ARM64 release qualification where supported; broader concurrency, resource, and recovery testing.
4. Authorized license terms, release signing, SBOM, reproducible artifacts, and clean consumer installation.

**Do not treat this public status record as a substitute for the complete internal assurance report.** The protocol and SDK security claims must be matched to the exact source revision and independently verified before production approval.

For controlled technical evaluation and review, contact QRCS Corporation at https://qrcscorp.ca/.
