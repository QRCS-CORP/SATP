# SATP public protocol assurance

QRCS Corporation · 27 December 2026 · QRCS-PSAAS-1.1

**QRCS has completed public qualification of the measured native C configurations.** All 38 planned job results are accounted for. Both cipher profiles met the line and branch coverage targets, passed the revision-2 interoperability workloads and verified terminal receive handling. No public execution remains in the frozen plan.

The [acceptance decision](RELEASE_GATES.md) closes R-01 under the revision-2 contract and R-04 under conditional reliance on RCS-256 and SCB for the measured configurations. QSC’s broader design holds remain in effect. The [catalogue](index.json) links each result to its source, job and archive. The [campaign register](campaign.json) records the review, findings, coverage calculation and acceptance limits.

## Protocol and assumptions

SATP establishes a symmetric authenticated tunnel using pre-provisioned credentials. Each credential supplies 1,024 consumable leaves. The revision-2 exchange binds the version, cipher configuration, complete key identity and two fresh 32-byte contributions to directional derivation and confirmation. Both peers must use the same revision and profile. Channel establishment precedes application admission.

The review considered active network interference, replay, malformed and incomplete frames, sequence exhaustion, credential disclosure, state loss and concurrency. Secret custody, independent monotonic state, fresh entropy and a trustworthy clock are assumptions. Persistent reservation, restart recovery and revocation depend on the deployment. The [conformance addendum](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) maps the revised documents to the native implementation.

## Results by discipline

| Area | Measured result |
|---|---|
| Source and state handling | Review dispositions for 99 definitions and ten headers. The review traces frame bounds, authentication, counters, lifecycle, disposal and ownership. |
| Memory and arithmetic | The original Linux scalar runs covered 15 CTest target executions and 56 named lifecycle groups per profile. ASan, UBSan and leak detection reported no failure in those workloads. |
| Exchange and failure paths | Four targeted revision-2 native jobs covered six CTest target executions and 18 named group executions. The residual fixtures passed ten checks per cipher under sanitizers, including terminal transmit and receive failure. |
| Concurrency and interoperability | A separately implemented client established protected sessions with the native server. Both profiles exercised queued admission, active service, pause, resume, independent session state and listener drain. Separate TSan workloads reported no race. |
| Static analysis | Original Clang analysis recorded zero SATP diagnostics and ten distinct QSC diagnostics. macOS x64 CodeQL produced zero SARIF results and ran 12 native groups per profile. Dependency diagnostics remain separately identified. |
| Fuzzing | Three header and state targets each completed 1,801 seconds without a crash artifact. |
| Bounded verification | CBMC reported 5,637 checks, nine explicit harness assertions and zero failures for the checked decoder with a 32-byte body bound and unwind 65. |
| Timing and binary analysis | Dudect recorded 749,835 fixed-KID observations in three repetitions, with a peak absolute t-statistic of 3.51. BINSEC 0.11.3 completed one constrained scalar ELF32 AES initialization and disposal path with 191 control-flow and 314 memory checks. |
| Hosted controls | H-03 verified synchronized increments under Clang 18 TSan. H-04 identified the expected CodeQL rule and location. H-05 distinguished covered and uncovered positions. H-10 verified the supported solver pair, reachability and positive and negative controls. |

The 38 job records comprise 15 original jobs, five revision-2 jobs and 18 residual jobs. Tool controls qualify the measurement method. Repeated observations across platforms and earlier revisions do not increase the number of distinct properties. The [execution notes](Runners/README.md) explain why 36 successful job conclusions and two completed workloads with reconciled coverage reports support 38 dispositions.

## Production coverage

| Cipher profile | Line coverage, lower bound | Branch coverage | Targets |
|---|---:|---:|---|
| RCS-256 | 2,234 / 2,350 (95.06%) | 788 / 870 (90.57%) | Met |
| AES-256-GCM | 2,285 / 2,401 (95.17%) | 813 / 896 (90.74%) | Met |
| Required | 95% | 90% | |

These cumulative Linux scalar results retain all six production files. The calculation uses matching observations for unchanged code, revision-2 evidence for the changed exchange and three measured new executable lines. Each profile added 15 previously unobserved branch outcomes, including the four new receive outcomes. The catalogue retains the historical measurements and the register identifies each additional outcome. No denominator exclusions were applied.

## Interoperability and platform limits

Each profile ran on Windows x64 with MSVC, macOS Intel and ARM64 with Apple Clang, and Linux x64 with Clang scalar instrumentation and GCC 14 AVX2-AESNI and AVX512-VAES builds. The [independent client](Residual/peer.c) implements wire encoding and state separately from SATP, uses the same pinned QSC primitives and runs in the same process as the native server. The evidence covers that direction of interoperability. Earlier [core comparisons](Evidence/RESULTS.md) cover OpenSSL EVP AES-GCM and RCS source vectors.

## Symbolic evidence and implementation correspondence

The [revision-2 model](PA04/satp_v2_freshness.spthy) verified seven lemmas covering honest reachability, conditional server agreement and client confirmation, conditional record origin and secrecy, per-run uniqueness and server-session separation. The original Tamarin 1.10.0 and Maude 3.2 compatibility warning stays attached to that result.

The [residual model](Residual/residual.spthy) verified eight lemmas with Tamarin 1.12.0 and Maude 3.5.1. A witness reaches admission and completion under partial disclosure. The remaining lemmas cover the two directional keys, paired identity binding, conditional server and admission origin, direction separation and single reservation. These results assume ideal primitives and model-specific provisioning and compromise conditions. A symbolic reservation does not enforce persistent leaf use. The formal manuscript analyzes RCS-256. The AES-GCM implementation has its own runtime evidence.

## Findings and dependency scope

- **F04** — The fresh server contribution and authenticated context separate sessions. The native and revision-2 symbolic evidence supports the corrected exchange.
- **F05** — The sender consumes the sequence before transformation. A failed transform or incomplete transmission ends the session. Both profiles verified terminal transmit behavior.
- **RX-TERM** — The client and server distinguish header rejection before transformation from a failed protected error transform. The latter terminated processing without a callback or sequence advance in both profiles.

The [pinned QSC revision](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) matches all 59 files in the RCS comparison and 57 in the historical AES comparison. The two AES differences concern the socket client. The [dependency decision](RELEASE_GATES.md#qsc-evidence-applicable-to-satp) maps the GCM and RCS evidence to the actual build profiles, resolves the recorded diagnostics for SATP and preserves QSC’s design limits.

## Traceability

| Evidence | Recorded revision |
|---|---|
| Original runtime and formal work | [1462da2](https://github.com/QRCS-CORP/SATP/commit/1462da21d79e27e19bccf0d7321535f14909386d) |
| Analytical fixtures | [b4c1c74](https://github.com/QRCS-CORP/SATP/commit/b4c1c74e96e64d4fecd7bb01bd3f5e31e1bae752) |
| Revision-2 native exchange and symbolic work | [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0271a8c1d95ed271707cbb0de9d9466bb2) and [628d58d](https://github.com/QRCS-CORP/SATP/commit/628d58d53b8a7df91540fe116d34231143ee536e) |
| RX-TERM production source | [46d4d21](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5) |
| Residual execution and accelerated allocations | [6a1a4e4](https://github.com/QRCS-CORP/SATP/commit/6a1a4e4d516f18dc1f66fc2abecb2db6b7117e7c) and [faa636c](https://github.com/QRCS-CORP/SATP/commit/faa636c036ee572dbd212919b9230d4627e30c12) |

See [evidence custody](Evidence/README.md) for archive verification and the [publication checksums](SHA256SUMS). The public distribution is governed by [QRCS-PREL](../License.txt). Private SDK execution remains deferred.
