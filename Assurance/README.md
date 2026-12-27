# SATP protocol assurance and verification evidence

QRCS Corporation | Engineering Assurance | 26 December 2026

SATP is a symmetric authenticated tunneling protocol for pre-provisioned device credentials. The public native C implementation has completed its scheduled QRCS-PSAAS-1.1 public assurance execution: **20 of 20 hosted jobs passed across six successful runs**, including the five targeted revision-2 exchange and symbolic-model jobs. The [evidence catalogue](index.json) records every accepted job, immutable source revision, tool scope, artifact identifier and SHA-256 digest. Public assurance is accepted for the demonstrated scope; the mandatory requirements for full protocol qualification remain in the [release gates](RELEASE_GATES.md).

## Evaluated implementation and threat model

The public research and evaluation library includes credential derivation, the two-message authenticated exchange, protected-record processing, checked framing, connection allocation, and client/server lifecycle. It supports separately compiled RCS-256 and AES-256-GCM wire profiles. The inventory comprises 1,024 consumable leaves per credential; protected credential custody and independently trusted monotonic state are operational requirements. Channel confirmation and application admission are distinct.

The threat assessment considers active network interception, alteration, replay, malformed input, truncation, sequencing and exhaustion, selected credential compromise, state loss and concurrency. The evidence addresses these properties under its documented fixture, profile and trust assumptions. A protected hardware/provider lifecycle, independent authenticated peer, cross-host recovery, broader compromise cases and commercial SDK interfaces are separate qualification boundaries.

| Baseline | Immutable revision |
|---|---|
| Original PA-03 native/runtime, fuzz and symbolic evidence | [1462da2](https://github.com/QRCS-CORP/SATP/commit/1462da21d79e27e19bccf0d7321535f14909386d) |
| Corrected analytical runner | [b4c1c74](https://github.com/QRCS-CORP/SATP/commit/b4c1c74e96e64d4fecd7bb01bd3f5e31e1bae752) |
| Revision-2 native exchange | [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0271a8c1d95ed271707cbb0de9d9466bb2) |
| Revision-2 model and evaluated public source at publication | [628d58d](https://github.com/QRCS-CORP/SATP/commit/628d58d53b8a7df91540fe116d34231143ee536e) |
| External QSC dependency | [4889ff0](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) |

The revision-2 exchange adds an independently generated 32-byte server token to the response. Version, cipher configuration, complete key identity and both fresh tokens are bound to the directional derivation and confirmation. The server fails closed on entropy failure; the client verifies the full response and authenticated confirmation before establishment. Both endpoints must use revision 2 and the same cipher profile. The [implementation conformance addendum](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) describes the exact wire and operational contract and the remaining normative specification work.

## Hosted assurance results

| Discipline | Verified result and scope |
|---|---|
| Native memory/arithmetic/lifecycle | Original instrumented Linux x64 scalar RCS and AES-GCM: 15 CTest target executions, 56 named lifecycle groups per profile, ASan/UBSan/LSan clean for the executed workloads. |
| Thread instrumentation | Separate TSan runs for selected live workloads in both profiles, including the revised IPv4/IPv6 fixtures; no reported race in these workloads. |
| Static analysis | Both Clang profile jobs: zero SATP diagnostics, ten distinct QSC dependency diagnostics separately assessed; macOS x86-64 CodeQL profiles: zero SARIF results, 12 native groups per profile. Shared positive/negative control gaps remain. |
| Fuzzing | Three distinct header/state targets completed 1,801 seconds each without a crash artifact. Target-specific execution counts are indexed separately. |
| Bounded verification | CBMC checked-frame decoder: 5,637 reported checks, nine explicit harness assertions, zero failures; bounded harness with input body at most 32 bytes and unwind 65. |
| Statistical leakage | Dudect selected fixed-KID timing assessment: 749,835 observations across three repetitions; peak reported absolute t-statistic 3.51. |
| Relational binary verification | BINSEC 0.11.3 exact scalar ELF32 AES initialization/disposal fixture: one completed constrained path; 191/191 control-flow checks and 314/314 memory checks. |
| Revision-2 native exchange | Four targeted Linux x64 scalar jobs, six CTest target executions and 18 named group executions. Runtime and separate thread instrumentation passed on both profiles. |
| Revision-2 symbolic analysis | Tamarin 1.10.0: seven verified lemmas; successful well-formedness and honest-reachability witness. Maude 3.2 compatibility warning retained. |

A job, CTest target, named group, fuzzer execution, CBMC check, timing observation and symbolic lemma are distinct counting units. The original and revision-2 named workloads overlap; the results are not additive counts of unique security properties.

Earlier [integrated engineering qualification](QPA-SATP-04.md) and [direct native profiles](QPA-SATP-01.md) retain Windows/MSVC and Linux/GCC functional evidence, including scalar, AVX2-AESNI and AVX512-VAES Linux direct profiles. The PA-03 macOS scalar functionality and analysis are similarly baseline-specific. The revised handshake's measured native scope is Linux x64 scalar; current Windows, macOS, ARM64 and accelerated revision-2 configurations require their own applicable evidence.

The historical [core evidence](Evidence/RESULTS.md) includes OpenSSL EVP AES-GCM record comparisons and RCS fixed vectors from the pinned QSC implementation. Primitive/reference comparison is not independently implemented authenticated endpoint interoperability.

## Production coverage

All denominators are retained. The original PA-03 measurements met the 95% line and 90% branch criteria. PA-04 targeted revision-2 instrumentation measures the changed exchange and selected live paths. The conservative cross-revision reconciliation retains matching unchanged-source observations and uses only the current capture for changed exchange code.

| Scope | RCS lines | RCS branches | AES-GCM lines | AES-GCM branches |
|---|---:|---:|---:|---:|
| Original full PA-03 | 2,251/2,340 (96.20%) | 782/860 (90.93%) | 2,311/2,400 (96.29%) | 807/886 (91.08%) |
| Revision-2 targeted PA-04 | 1,410/2,347 (60.08%) | 343/866 (39.61%) | 1,461/2,398 (60.93%) | 360/892 (40.36%) |
| Conservative reconciliation | 2,231/2,347 (95.06%) | 773/866 (89.26%) | 2,282/2,398 (95.16%) | 798/892 (89.46%) |

The reconciliation is not a full instrumented revision-2 execution. The 90% branch target remains short by seven RCS and five AES-GCM branch outcomes on the reconciled denominators. Concurrent independent authenticated sessions, pause/resume transitions and terminal transform failure remain targeted state/coverage obligations; no uncovered outcomes are excluded.

## Symbolic model and implementation correspondence

The [revision-2 Tamarin model](PA04/satp_v2_freshness.spthy) and [formal hosted result](https://github.com/QRCS-CORP/SATP/actions/runs/52057417907) establish seven model results:

- Honest reachability (existential witness).
- Conditional server agreement and conditional client confirmation.
- Conditional record origin and conditional record secrecy.
- Per-run record uniqueness and server-session separation.

The model uses ideal freshness, symbolic encryption and KDF, a single abstract profile, conditional leaf-compromise assumptions and at most two client-to-server records. Its fresh server contribution corresponds to the revised native exchange; the five named KX tests exercise authenticated bidirectional session establishment, distinct server contributions, entropy failure, token integrity and incomplete response. Earlier version-1 model results, including its duplicate-server-state reachability witness, remain historical evidence rather than new properties or current revision-2 failures.

Direct session-key secrecy, key-compromise impersonation, unknown-key-share analysis, concrete directional key/nonce bounds by profile, full transport/state/recovery correspondence and normative specification adoption remain required for broader formal acceptance. Tamarin functional controls and results are retained; its Maude 3.2 vendor compatibility warning remains an explicit toolchain disposition.

## Dependency assurance

SATP consumes the pinned [QSC source](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Applicable component evidence is referenced through the [QSC assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/index.json) and [QSC assurance overview](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). The component/version comparison covered 57 pinned source/header blobs: 56 matched the recorded catalogue counterparts; the AES unit differs from a later initialization-hardening baseline. The evaluated pin is retained, and the later AES evidence is not inherited. Matching configuration matters (default RCS-256 14 rounds and Keccak 24 rounds); RCS design assurance and untested release architectures remain separate. The selected binary and timing results apply only to their exact fixtures.

## Findings, acceptance and reproducibility

F04's revision-2 technical remediation is supported by the targeted native and seven scoped symbolic results. F05's sequence consumption and terminal-send contract is reconciled in the conformance addendum; normative specification adoption remains pending. Full function-level source-review sign-off, residual state coverage, shared toolchain controls, independent endpoint, broader formal properties, and applicable deployment and release configurations remain explicit acceptance conditions. Source fixes and verification for commercial-only interfaces are outside this public acceptance record.

The publication is a scoped QRCS engineering evidence acceptance dated 26 December 2026, authorized by the repository owner. The public campaign's planned execution and consolidated publication are complete; full protocol, commercial SDK, deployment and independent third-party assurance are separate, unaccepted scopes.

- [Evidence catalogue and job results](index.json) — exact source, individual results, run IDs, artifact SHA-256 values and evidence boundaries.
- [Evidence custody and integrity](Evidence/README.md) — original evidence retention and historical records.
- [Reproduction and workflow references](Runners/README.md) — exact hosted entry points and baseline constraints.
- [Release gates](RELEASE_GATES.md) — remaining acceptance conditions.
- [Publication SHA-256 manifest](SHA256SUMS) — verify from the repository root with `sha256sum -c Assurance/SHA256SUMS`.

Public distribution is governed by [QRCS-PREL](../License.txt). Commercial and production use require separate QRCS authorization.
