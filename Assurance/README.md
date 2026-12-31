# SATP public protocol assurance

QRCS Corporation · QRCS-PSAAS 1.1 and the QRCS Assurance Project Template · Evidence reconciled 31 December 2026

**QRCS accepted the measured native C configurations on 28 December 2026 and closed the engineering audit under scoped acceptance on 30 December.** Both RCS-256 and AES-256-GCM passed the [transport](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) and [automatic cleanup](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) regressions. These results close TR-01 through TR-03. The [final measured source](https://github.com/QRCS-CORP/SATP/commit/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86) meets both cumulative coverage targets.

The [PA-05 decision](RELEASE_GATES.md#acceptance-decisions) resolves R-01 under the revision-2 contract and R-04 under conditional reliance on RCS-256 and SCB for those configurations. The [campaign register](campaign.json) records the source review, criteria and dispositions. The [evidence catalogue](index.json) maps each observation to its revision, job and archive. This reconciliation preserves those decisions and uses only retained records.

## Protocol and assumptions

SATP establishes a symmetric authenticated tunnel using pre-provisioned credentials. Each credential supplies 1,024 consumable leaves. The revision-2 exchange binds the version, cipher configuration, complete key identity and two fresh 32-byte contributions to directional derivation and confirmation. Both peers must use the same revision and profile. Channel establishment precedes application admission.

The [revision-2 specification](../docs/pdf/satp_specification.pdf) defines the exchange. The review considered active network interference, replay, malformed and incomplete frames, sequence exhaustion, credential disclosure, state loss and concurrency. Secret custody, independent monotonic state, fresh entropy and a trustworthy clock are assumptions. Persistent reservation, restart recovery and revocation depend on the deployment. The [conformance addendum](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) maps the revised documents to the native implementation.

## Source changes and review

The review covers six native C translation units, ten headers and the CMake and Visual Studio inputs. The [source inventory](campaign.json) gives a disposition and source location for each of the 99 definitions. The 18 files in [Source/SATP](../Source/SATP/) form Git tree `ab59d90b7439eb451d5ff432dd0ae46b49e7b725`. The [profile settings](../Source/SATPProfile.props) have Git object ID `e06d9b4e24b07c4b1558fbc3db9beee219556df1`. Both match the shared implementation reviewed at closeout.

| Revision | Change and review outcome |
|---|---|
| [7ea64f8](https://github.com/QRCS-CORP/SATP/commit/7ea64f8cd998ace074e22c079fb8cf963dde86b5) to [f226ef9](https://github.com/QRCS-CORP/SATP/commit/f226ef9500d8d7e884cdb7e24617da456b3db589) | CMake registration, QSC location and Visual Studio cipher isolation changed. The [integrated engineering results](QPA-SATP-04.md) apply to those build inputs. |
| [80b815c](https://github.com/QRCS-CORP/SATP/commit/80b815c09a4d35176553c4bd4e278b07eda666b5) | Removed unused assignments without changing the wire fields or ownership order. |
| [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0271a8c1d95ed271707cbb0de9d9466bb2) | Revision 2 adds the server contribution. Both peers require the revised response. Channel confirmation and application admission remain separate. |
| [46d4d21](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5) | RX-TERM distinguishes rejection before a transform from a terminal transform failure. |
| [7df0a50](https://github.com/QRCS-CORP/SATP/commit/7df0a507b669a5bd8f110dd89dedf419875d1dd3) | The server worker exits on failed record resize and the client reuses the existing pre-session encoder. The [targeted fixture](Residual/transport_regression.c) checks both changes. |
| [ead4c67](https://github.com/QRCS-CORP/SATP/commit/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86) | The client suppresses the close notification after unsuccessful authentication. The [cleanup fixture](Residual/cleanup_regression.c) verifies automatic closure and disposal through both address-family entry points. |

## Results by discipline

| Area | Measured result |
|---|---|
| Source and state handling | Review dispositions for 99 definitions and ten headers. The review traces frame bounds, authentication, counters, lifecycle, disposal and ownership. |
| Memory and arithmetic | The two original Linux scalar runtime jobs covered 15 CTest targets in total, seven for RCS and eight for AES-GCM. Each profile exercised 56 named lifecycle groups. ASan, UBSan and leak detection reported no failure in those workloads. |
| Exchange and failure paths | Four targeted revision-2 native jobs covered six CTest target executions and 18 named group executions. The residual fixtures passed ten checks per cipher under sanitizers, including explicit silent closure and terminal receive handling. The cleanup fixture passed four new groups per cipher. |
| Concurrency and interoperability | A separately implemented client established protected sessions with the native server. Both profiles exercised queued admission, active service, pause, resume, independent session state and listener drain. Separate TSan workloads reported no race. |
| Static analysis | Original Clang analysis recorded zero SATP diagnostics and ten distinct QSC diagnostics. macOS x64 CodeQL produced zero SARIF results and ran 12 native groups per profile. Dependency diagnostics remain separately identified. |
| Fuzzing | Each target ran for 1,801 seconds against a 1,800-second budget. The [header](https://github.com/QRCS-CORP/SATP/actions/runs/52012434236/job/160817719745) completed 599,485,649 inputs, the [RCS state target](https://github.com/QRCS-CORP/SATP/actions/runs/52012434236/job/160817719756) 974,275 and the [AES-GCM state target](https://github.com/QRCS-CORP/SATP/actions/runs/52012434236/job/160817719527) 382,978. No sanitizer failure or crash artifact was recorded. |
| Bounded verification | CBMC reported 5,637 checks, nine explicit harness assertions and zero failures for the checked decoder with a 32-byte body bound and unwind 65. |
| Timing and binary analysis | Dudect measured `satp_extract_device_key` with a fixed public KID in the scalar RCS build. Across 749,835 observations, the three peak absolute t-statistics were 2.15, 2.69 and 3.51. None exceeded the selected threshold. This observation applies only to that workload. BINSEC 0.11.3 completed one constrained scalar ELF32 AES initialization and disposal path with 191 control-flow and 314 memory checks. |
| Hosted controls | H-03 verified synchronized increments under Clang 18 TSan. H-04 identified the expected CodeQL rule and location. H-05 distinguished covered and uncovered positions. H-10 verified the supported solver pair, reachability and positive and negative controls. |

### How to count the results

The [catalogue](index.json) contains **42 measured jobs across 11 runs**. The total comprises 15 original, five revision-2, 18 residual, two transport and two cleanup jobs. Of these, 39 include product workloads or analysis. H-03, H-04 and H-05 are standalone tool controls. H-10 shares the [residual model job](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927025) and adds no job to the total.

GitHub recorded 40 successful conclusions. The [RCS](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927062) and [AES-GCM](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927021) fault jobs each passed all ten checks before the coverage reporting step failed. Reviewers recovered the measurements from the original logs and [LLVM exports](Runners/README.md#reconcile-coverage-from-retained-data). The catalogue preserves both GitHub failure conclusions. Two AVX-512 host allocations stopped before compilation and contribute no product result.

## Production coverage

| Cipher profile | Line coverage, lower bound | Branch coverage | Targets |
|---|---:|---:|---|
| RCS-256 | 2,225 / 2,341 (95.04%) | 786 / 866 (90.76%) | Met |
| AES-256-GCM | 2,276 / 2,392 (95.15%) | 811 / 892 (90.92%) | Met |
| Required | 95% | 90% | |

These cumulative Linux scalar figures cover all six production files. The [final calculation](Residual/cleanup_coverage.py) reconstructs the previous transport branch counts, retains all 116 prior line misses per profile and verifies fresh observations at all three changed cleanup statements. The cleanup runs added two previously unobserved branch outcomes per profile. The [reproduction instructions](Runners/README.md#reconcile-coverage-from-retained-data) distinguish the new measurements from inherited coverage.

## Interoperability and platform limits

Earlier peer and lifecycle measurements for each profile ran on Windows x64 with MSVC, macOS Intel and ARM64 with Apple Clang, and Linux x64 with Clang scalar instrumentation and GCC 14 AVX2-AESNI and AVX512-VAES builds. The [independent client](Residual/peer.c) implements wire encoding and state separately from SATP, uses the same pinned QSC primitives and runs in the same process as the native server. The evidence covers that direction of interoperability. Earlier [core comparisons](Evidence/RESULTS.md) cover OpenSSL EVP AES-GCM and RCS source vectors.

## Symbolic evidence and implementation correspondence

The [original model run](https://github.com/QRCS-CORP/SATP/actions/runs/52023486176/job/160853049353) reached the duplicate server-state trace recorded as F04 for revision 1. The corrected exchange has its own evidence.

The [revision-2 model](PA04/satp_v2_freshness.spthy) covers at most two client-to-server data records per session. Its [recorded run](https://github.com/QRCS-CORP/SATP/actions/runs/52057417907/job/160962344924) verified seven lemmas covering honest reachability, conditional server agreement and client confirmation, conditional record origin and secrecy, per-run uniqueness and server-session separation. The original Tamarin 1.10.0 and Maude 3.2 compatibility warning stays attached to that result.

Tamarin 1.12.0 and Maude 3.5.1 [verified eight lemmas](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927025) in the [residual model](Residual/residual.spthy). A witness reaches admission and completion under partial disclosure. The remaining lemmas cover the two directional keys, paired identity binding, conditional server and admission origin, direction separation and single reservation. These results assume ideal primitives and model-specific provisioning and compromise conditions. A symbolic reservation does not enforce persistent leaf use. The [formal manuscript](../docs/pdf/satp_formal.pdf) analyzes RCS-256. The AES-GCM implementation has its own runtime evidence.

## Findings and dependency scope

- **F04** — The fresh server contribution and authenticated context separate sessions. The native and revision-2 symbolic evidence supports the corrected exchange.
- **F05** — S01 verifies sequence consumption, cleared output and explicit silent close after a failed transform.
- **RX-TERM** — Both roles stopped after a failed protected error transform without advancing the receive sequence or delivering plaintext. The server still issued its disconnect callback before releasing the slot.
- **TR-01** — LF51 had checked eventual cleanup. The targeted server case observed one post-admission read, one failed resize, no subsequent read or delivery, one disconnect and a released slot in each profile.
- **TR-02** — LF55 had checked the status byte. The targeted client case verified exactly 22 bytes, the correct error flag, one-byte length, reserved sequence, valid UTC and requested status in each profile.
- **TR-03** — The [automatic cleanup path](../Source/SATP/client.c#L97) suppresses notification after unsuccessful authentication. Four cases per cipher verified closure and disposal after failed authentication transforms and incomplete writes. Each case terminated with peer EOF, no further record attempt and no application callback.

The [pinned QSC revision](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) matches all 59 files in the RCS comparison and 57 in the historical AES comparison. The two AES differences concern the socket client. The [dependency decision](RELEASE_GATES.md#qsc-evidence-applicable-to-satp) maps the GCM and RCS evidence to the actual build profiles, resolves the recorded diagnostics for SATP and preserves QSC’s design limits. The [RCS reference reconciliation](RELEASE_GATES.md#retained-rcs-reference-evidence) credits the matching authenticated RCS-256 configuration with 14 rounds and full-round KMAC. QSC’s 2,912 reference comparisons span multiple profiles and remain component evidence.

## Traceability

| Evidence | Recorded revision |
|---|---|
| Original runtime and formal work | [1462da2](https://github.com/QRCS-CORP/SATP/commit/1462da21d79e27e19bccf0d7321535f14909386d) |
| Analytical fixtures | [b4c1c74](https://github.com/QRCS-CORP/SATP/commit/b4c1c74e96e64d4fecd7bb01bd3f5e31e1bae752) |
| Revision-2 native exchange and symbolic work | [f111de0](https://github.com/QRCS-CORP/SATP/commit/f111de0271a8c1d95ed271707cbb0de9d9466bb2) and [628d58d](https://github.com/QRCS-CORP/SATP/commit/628d58d53b8a7df91540fe116d34231143ee536e) |
| RX-TERM production source | [46d4d21](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5) |
| Residual execution and accelerated allocations | [6a1a4e4](https://github.com/QRCS-CORP/SATP/commit/6a1a4e4d516f18dc1f66fc2abecb2db6b7117e7c) and [faa636c](https://github.com/QRCS-CORP/SATP/commit/faa636c036ee572dbd212919b9230d4627e30c12) |

The [transport execution](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) used Ubuntu 24.04 x64, Clang 18.1.3, AddressSanitizer, UndefinedBehaviorSanitizer and leak detection. Both jobs passed both named groups. The server fixture supplies an established channel and exercises native protected admission over a local socket pair. Earlier platform jobs retain their own revision and scope.

The [cleanup execution](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) used the same Ubuntu and Clang profiles and sanitizer options. It invoked both native client entry points with a simulated established channel and local socket pairs. All eight groups verified automatic cleanup. Earlier handshake and platform results retain their original scope.

The [custody record](Evidence/README.md) accounts for 44 original archives, including the two allocation records. Review of the archives confirmed their sizes, SHA-256 digests and ZIP integrity, plus 275 listed payload digests. The [runbook](Runners/README.md) identifies the workflows, fixtures and coverage reconstruction steps. Verify the [publication checksums](SHA256SUMS) from the repository root with `sha256sum -c Assurance/SHA256SUMS`. [QRCS-PREL](../License.txt) governs the public distribution.
