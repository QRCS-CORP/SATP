# SATP public protocol assurance

QRCS Corporation · 28 December 2026 · QRCS-PSAAS-1.1

**Both transport corrections passed under RCS-256 and AES-256-GCM.** The [public regression](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) verified that the server worker stopped after a failed record-buffer resize and that the client sent the expected pre-session error frame. The revised native source meets both cumulative coverage targets. The review reconciles 40 measured jobs across ten runs.

**Current disposition — scoped engineering acceptance.** TR-03 remains open. The client requests a close notification after unsuccessful application authentication. The existing test verifies only an explicit silent close. The [earlier acceptance decision](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/RELEASE_GATES.md) remains attached to its measured revision.

The [acceptance decision](RELEASE_GATES.md) closes R-01 under the revision-2 contract and R-04 under conditional reliance on RCS-256 and SCB for the measured configurations. QSC’s broader design holds remain in effect. The [catalogue](index.json) links each result to its source, job and archive. The [campaign register](campaign.json) records the review, findings, coverage calculation and acceptance limits.

## Protocol and assumptions

SATP establishes a symmetric authenticated tunnel using pre-provisioned credentials. Each credential supplies 1,024 consumable leaves. The revision-2 exchange binds the version, cipher configuration, complete key identity and two fresh 32-byte contributions to directional derivation and confirmation. Both peers must use the same revision and profile. Channel establishment precedes application admission.

The review considered active network interference, replay, malformed and incomplete frames, sequence exhaustion, credential disclosure, state loss and concurrency. Secret custody, independent monotonic state, fresh entropy and a trustworthy clock are assumptions. Persistent reservation, restart recovery and revocation depend on the deployment. The [conformance addendum](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) maps the revised documents to the native implementation.

## Source changes and review

The review covers six native C translation units, ten headers and the CMake and Visual Studio inputs. The [source inventory](campaign.json) gives a disposition and source location for each of the 99 definitions. The two editions share the same 18-file native subtree, including the Visual Studio project and filters. The common profile property file also matches. This comparison establishes source identity only.

| Revision | Change and review outcome |
|---|---|
| [7ea64f8](https://github.com/QRCS-CORP/SATP/commit/7ea64f8) to [f226ef9](https://github.com/QRCS-CORP/SATP/commit/f226ef9) | CMake registration, QSC location and Visual Studio cipher isolation changed. The [integrated engineering results](QPA-SATP-04.md) apply to those build inputs. |
| [80b815c](https://github.com/QRCS-CORP/SATP/commit/80b815c) | Removed unused assignments without changing the wire fields or ownership order. |
| [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0) | Revision 2 adds the server contribution. Both peers require the revised response. Channel confirmation and application admission remain separate. |
| [46d4d21](https://github.com/QRCS-CORP/SATP/commit/46d4d21) | RX-TERM distinguishes rejection before a transform from a terminal transform failure. |
| [7df0a50](https://github.com/QRCS-CORP/SATP/commit/7df0a507b669a5bd8f110dd89dedf419875d1dd3) | The server worker exits on failed record resize and the client reuses the existing pre-session encoder. The [targeted fixture](Residual/transport_regression.c) checks both changes. |

## Results by discipline

| Area | Measured result |
|---|---|
| Source and state handling | Review dispositions for 99 definitions and ten headers. The review traces frame bounds, authentication, counters, lifecycle, disposal and ownership. |
| Memory and arithmetic | The two original Linux scalar runtime jobs covered 15 CTest targets in total, seven for RCS and eight for AES-GCM. Each profile exercised 56 named lifecycle groups. ASan, UBSan and leak detection reported no failure in those workloads. |
| Exchange and failure paths | Four targeted revision-2 native jobs covered six CTest target executions and 18 named group executions. The residual fixtures passed ten checks per cipher under sanitizers, including explicit silent closure and terminal receive handling. |
| Concurrency and interoperability | A separately implemented client established protected sessions with the native server. Both profiles exercised queued admission, active service, pause, resume, independent session state and listener drain. Separate TSan workloads reported no race. |
| Static analysis | Original Clang analysis recorded zero SATP diagnostics and ten distinct QSC diagnostics. macOS x64 CodeQL produced zero SARIF results and ran 12 native groups per profile. Dependency diagnostics remain separately identified. |
| Fuzzing | Three header and state targets each completed 1,801 seconds without a crash artifact. |
| Bounded verification | CBMC reported 5,637 checks, nine explicit harness assertions and zero failures for the checked decoder with a 32-byte body bound and unwind 65. |
| Timing and binary analysis | Dudect recorded 749,835 fixed-KID observations in three repetitions, with a peak absolute t-statistic of 3.51. BINSEC 0.11.3 completed one constrained scalar ELF32 AES initialization and disposal path with 191 control-flow and 314 memory checks. |
| Hosted controls | H-03 verified synchronized increments under Clang 18 TSan. H-04 identified the expected CodeQL rule and location. H-05 distinguished covered and uncovered positions. H-10 verified the supported solver pair, reachability and positive and negative controls. |

The 40 job records comprise 15 original, five revision-2, 18 residual and two transport jobs. GitHub recorded 38 successful job conclusions. Two earlier jobs finished their workloads before coverage reporting failed. The [execution notes](Runners/README.md) explain how the retained exports resolve those two results. Tool controls, repeated groups, allocation refusals and separate engineering builds add no product claims.

## Production coverage

| Cipher profile | Line coverage, lower bound | Branch coverage | Targets |
|---|---:|---:|---|
| RCS-256 | 2,225 / 2,341 (95.04%) | 784 / 866 (90.53%) | Met |
| AES-256-GCM | 2,276 / 2,392 (95.15%) | 809 / 892 (90.70%) | Met |
| Required | 95% | 90% | |

These cumulative Linux scalar figures cover all six production files. The [calculation](Residual/transport_coverage.py) preserves all 116 prior line misses per profile. It removes the two deleted client conditions and requires a fresh observation of the server allocation-failure outcome. All eight added or replacement executable lines ran in both profiles. The [reproduction instructions](Runners/README.md#reconcile-coverage-from-retained-data) distinguish the new measurements from inherited coverage.

## Interoperability and platform limits

Earlier peer and lifecycle measurements for each profile ran on Windows x64 with MSVC, macOS Intel and ARM64 with Apple Clang, and Linux x64 with Clang scalar instrumentation and GCC 14 AVX2-AESNI and AVX512-VAES builds. The [independent client](Residual/peer.c) implements wire encoding and state separately from SATP, uses the same pinned QSC primitives and runs in the same process as the native server. The evidence covers that direction of interoperability. Earlier [core comparisons](Evidence/RESULTS.md) cover OpenSSL EVP AES-GCM and RCS source vectors.

## Symbolic evidence and implementation correspondence

The record model covers at most two client-to-server data records per session. The [revision-2 model](PA04/satp_v2_freshness.spthy) verified seven lemmas covering honest reachability, conditional server agreement and client confirmation, conditional record origin and secrecy, per-run uniqueness and server-session separation. The original Tamarin 1.10.0 and Maude 3.2 compatibility warning stays attached to that result.

The [residual model](Residual/residual.spthy) verified eight lemmas with Tamarin 1.12.0 and Maude 3.5.1. A witness reaches admission and completion under partial disclosure. The remaining lemmas cover the two directional keys, paired identity binding, conditional server and admission origin, direction separation and single reservation. These results assume ideal primitives and model-specific provisioning and compromise conditions. A symbolic reservation does not enforce persistent leaf use. The formal manuscript analyzes RCS-256. The AES-GCM implementation has its own runtime evidence.

## Findings and dependency scope

- **F04** — The fresh server contribution and authenticated context separate sessions. The native and revision-2 symbolic evidence supports the corrected exchange.
- **F05** — S01 verifies sequence consumption, cleared output and explicit silent close after a failed transform.
- **TR-03** — The [automatic cleanup path](../Source/SATP/client.c#L97) requests notification. Both address families need evidence of silent disposal after a failed authentication transform or incomplete write.
- **RX-TERM** — Both roles stopped after a failed protected error transform without advancing the receive sequence or delivering plaintext. The server still issued its disconnect callback before releasing the slot.
- **TR-01** — LF51 had checked eventual cleanup. The new server case observed one post-admission read, one failed resize, no subsequent read or delivery, one disconnect and a released slot in each profile.
- **TR-02** — LF55 had checked the status byte. The new client case verified exactly 22 bytes, the correct error flag, one-byte length, reserved sequence, valid UTC and requested status in each profile.

The [pinned QSC revision](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) matches all 59 files in the RCS comparison and 57 in the historical AES comparison. The two AES differences concern the socket client. The [dependency decision](RELEASE_GATES.md#qsc-evidence-applicable-to-satp) maps the GCM and RCS evidence to the actual build profiles, resolves the recorded diagnostics for SATP and preserves QSC’s design limits.

## Traceability

| Evidence | Recorded revision |
|---|---|
| Original runtime and formal work | [1462da2](https://github.com/QRCS-CORP/SATP/commit/1462da21d79e27e19bccf0d7321535f14909386d) |
| Analytical fixtures | [b4c1c74](https://github.com/QRCS-CORP/SATP/commit/b4c1c74e96e64d4fecd7bb01bd3f5e31e1bae752) |
| Revision-2 native exchange and symbolic work | [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0271a8c1d95ed271707cbb0de9d9466bb2) and [628d58d](https://github.com/QRCS-CORP/SATP/commit/628d58d53b8a7df91540fe116d34231143ee536e) |
| RX-TERM production source | [46d4d21](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5) |
| Residual execution and accelerated allocations | [6a1a4e4](https://github.com/QRCS-CORP/SATP/commit/6a1a4e4d516f18dc1f66fc2abecb2db6b7117e7c) and [faa636c](https://github.com/QRCS-CORP/SATP/commit/faa636c036ee572dbd212919b9230d4627e30c12) |

The [transport execution](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) used Ubuntu 24.04 x64, Clang 18.1.3, AddressSanitizer, UndefinedBehaviorSanitizer and leak detection. Both jobs passed both named groups. The server fixture supplies an established channel and exercises native protected admission over a local socket pair. Earlier platform jobs retain their own revision and scope.

See [evidence custody](Evidence/README.md) for archive verification and the [publication checksums](SHA256SUMS). The public distribution is governed by [QRCS-PREL](../License.txt). Private SDK execution remains deferred.
