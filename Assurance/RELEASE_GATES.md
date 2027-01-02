# SATP public acceptance decision

**QRCS Corporation · Public qualification accepted 28 December 2026 · Engineering review closed 30 December 2026**

SATP establishes a channel from provisioned symmetric credentials. QRCS accepted the measured native C builds of RCS-256 and AES-256-GCM under QRCS-PSAAS 1.1. The decision covers the tested exchange, record handling and connection lifecycle. The operator still decides who can use the channel and how to protect credentials across restarts.

## Basis for acceptance

| Evidence | Decision |
|---|---|
| [Measured jobs](Evidence/README.md) | All 42 have dispositions. Forty GitHub jobs succeeded. Two reporting steps failed after their workloads passed. The original compiler exports support the recovered coverage. |
| [Transport](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) and [automatic cleanup](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) | The server stopped after failed buffer growth. The client sent the correct early error and closed silently when authentication failed. Four transport and eight cleanup group executions passed. |
| [Coverage](README.md#production-coverage) | Both profiles met the 95% line and 90% branch criteria on the [final measured source](https://github.com/QRCS-CORP/SATP/commit/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86). |
| [Dependency review](#retained-rcs-reference-evidence) | The recorded QSC comparison supports R-04 for the specified profiles and assumptions. The [register](campaign.json) identifies the exact pin. |

The [27 December decision](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/RELEASE_GATES.md) retains QRCS approval of the revision-2 interpretation and conditional reliance on RCS-256 and SCB within its stated bounds. The owner authorized the cleanup correction, targeted regression and final publication. No risk waiver was granted.

## Acceptance decisions

| ID | Disposition | Decision and evidence |
|---|---|---|
| R-01 · Protocol and design | Accepted | QRCS-SATP-TS revision 2 applies with the [normative Annex D.1.3 clarification](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md#normative-interpretation-of-annex-d13). The error-record exception ends at the first transform attempt. The symbolic models retain their recorded assumptions. |
| R-02 · Source | Scoped acceptance | The register covers 99 definitions and ten headers. RX-TERM stops both receive loops on a failed protected error transform. Both profiles verified rejection before transformation, terminal failure, unchanged sequence and zero plaintext delivery. TR-01, TR-02 and TR-03 passed on both profiles. |
| R-03 · Hosted controls and analysis | Scoped acceptance | H-03, H-04 and H-05 met their control criteria. H-10 demonstrated the supported Tamarin and Maude pair, a reachable trace, positive secrecy and the expected negative result. Eight residual lemmas verified. The historical solver warning stays attached to its original results. |
| R-04 · QSC inheritance | Accepted with conditions | QRCS accepts the historical AES-GCM functional evidence and conditional reliance on stateful RCS-256 and the SCB passphrase helper only for the measured SATP configurations. QSC retains its broader design holds, including QSA-RCS-CL-DESIGN. |
| R-05 · Runtime, coverage and interoperability | Scoped acceptance | Both ciphers met the line and branch targets. The independent client exercised a native server, overlapping sessions, pause, resume and shutdown. Results cover Linux scalar and accelerated profiles, Windows x64 and both macOS architectures. |
| TR-03 · Automatic client cleanup | Remediated | Both address-family entry points closed silently and disposed their connections after a failed authentication transform or incomplete write in all eight group executions. |
| R-06 · Commercial interfaces | Deferred | The public decision gives no commercial SDK qualification or distribution authority. |
| R-07 · Deployment | Deployment-specific | Production operators must establish protected custody, independent monotonic state, interruption and rollback recovery, and admission and revocation policy. Loopback results confer no deployment approval. |

## QSC evidence applicable to SATP

The [build inventory](../Source/Test/CMakeLists.txt#L14) selects 28 C translation units. The comparison includes their 28 headers and three supporting headers. The [register](campaign.json) records Git object identities relative to [the SATP pin](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). File matches support reuse of the corresponding source contracts. Each execution retains its original compiler, configuration and binary identity.

| QSC baseline | Matching files | Accepted use |
|---|---:|---|
| [Historical AES](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) | 57/59 | The source and header for AES match exactly. Only `socketclient.c` and `socketclient.h` differ. They are outside the AES transform. SATP supplies its own transport evidence. |
| [RCS](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914) | 59/59 | Authenticated RCS-256 with the default 14 rounds and full-round KMAC. The [functional claim](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/claims.json) covers reference agreement and state tests. |
| [Catalogue checkout](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/qualification-status.json) | 58/59 | Only `aes.c` differs. The later scratch initialization, analyzer conclusions and replacement solver results stay with their original revision. |

### AES and common services

SATP uses a 32-byte AES key, a 16-byte per-record IV, the 21-byte header as associated data and a full tag. The [historical GCM comparisons](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/AES/README.md) support the primitive contract. The [SATP comparison](Evidence/RESULTS.md) and hosted profile records cover the integration. The [historical artifact record](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Common/Reports/StatusReconciliation/aes-archive-retention.json) distinguishes retained extracts from the original ZIPs. SATP takes no credit for missing historical solver files or later binary measurements.

The [historical GCC reports](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/AES/Results/Executions-static.md) identify a possible uninitialized round-key read at [aes.c line 2905](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/aes.c#L2905). In the valid AES-256-GCM scalar path, initialization sets 14 rounds. Both four-block paths prepare the key array before use at lines 4995 and 5115. The preparation loop at line 2883 clears and fills rows 0 through 14 inclusive. The GCM helper uses the encryption schedule in both directions. The reported read therefore has an initialized row under SATP's input contract. This source disposition leaves the original diagnostics intact.

The matched Keccak sources support cSHAKE-256 derivation and RCS authentication. The [SCB evidence](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SCB/Results/claims.json) supports the passphrase helper's implementation within the recorded seed and cost contracts. SATP uses 32-byte native credentials and CPU and memory cost settings of one. The helper also accepts a 64-byte seed. Deployment credential strength and broader SCB design claims remain separate. Entropy, threading, memory and socket results apply to the calls and platforms exercised at the pin.

### Diagnostics and configuration limits

The two archived Clang reports contain the same ten QSC findings per profile. Nine concern unused assignments. The remaining diagnostic concerns the Base64 streaming encoder in `encoding.c` at line 637. The GCC warning at [socketbase.c line 2507](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/socketbase.c#L2507) concerns a discarded event-loop wakeup read. Inspection of the six SATP and 28 QSC C units found no callers of `qsc_encoding_base64_stream_encode_update` or `qsc_socket_event_loop_wait`. These diagnostics remain QSC records outside the reviewed SATP call paths.

| SATP configuration | Applicable evidence for both profiles |
|---|---|
| Linux x64 scalar, Clang 18 | Instrumented failure and concurrency workloads. The QSC scalar profiles support source-level functional correspondence. |
| Linux x64, GCC 14 | AVX2-AESNI and AVX512-VAES peer jobs establish the measured integrations. The [QSC profile matrix](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/results.json) supplies backend-specific reference results. |
| Windows x64, MSVC | Scalar peer jobs and historical scalar component comparisons. |
| macOS Intel and ARM64, Apple Clang | Native peer jobs establish interoperability. Linux ARM results carry no Apple binary or timing claim. |

### Retained RCS reference evidence

On 30 December, QRCS credited the [independent Python comparisons](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/Tests/QSA-RCS-FUNC-003.json) and [RCS-256 known answers](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/Tests/QSA-RCS-FUNC-001.json) under `QSA-RCS-CL-FUNC`. The [QSC report](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/README.md) identifies the independent fixture generator. All 59 selected files at the [RCS baseline](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914) match the [SATP dependency pin](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Credit covers the authenticated RCS-256 functional contract with 14 rounds and full-round KMAC.

The [component matrix](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/results.json) counts 2,912 reference comparisons across 26 profiles, both key widths and both round settings. For each test ID, 52 current observations cover release and sanitizer builds. Six superseded observations per ID are excluded. The 13 default-round profiles account for 26 passing observations per ID and share one fixture digest. The comparison record combines both widths. The SATP catalogue still counts 42 jobs.

The [campaign register](campaign.json) lists the 13 artifact IDs and fixture digest under `qsc_inheritance.evidence_basis.RCS.reference_reconciliation`. Each result preserves its flags and binary digests. For example, the [GCC AES-NI record](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/Executions/16561115724/results.json) uses `-mno-avx`. It supports the component comparison only. SATP's AVX2 integration relies on its own job record. This reconciliation grants no target timing, binary equivalence or wider design approval.

### RCS design boundary

The [QSC claim register](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/Results/claims.json) holds `QSA-RCS-CL-DESIGN`. SATP keeps directional state across authenticated records, so the stateful composition condition applies. The [conditional assessment](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/RCS/README.md) relies on primitive security, distinct counter ranges, unambiguous framing and authenticated release. SATP serializes each direction, authenticates a fixed header and delivers only authenticated plaintext. The receive loops stop after a failed transform. S01 covers explicit silent closure on transmit failure. TR-03 verifies automatic client cleanup after unsuccessful authentication for each measured cipher. The symbolic results assume ideal encryption. Neither source equality nor interoperability proves the outstanding QSC design claim.

## Qualification boundary

R-01 and R-04 retain their original conditions. The four targeted Linux scalar jobs establish the three corrected transport and cleanup contracts. Key establishment, credential derivation, protected record format and ABI are unchanged. Earlier platform and formal evidence retains its measured scope. The public campaign is closed. R-06 reserves commercial qualification for the separate SDK assessment. Each deployment requires its own R-07 assessment.

The [assurance overview](README.md) explains the results. The [evidence catalogue](index.json) preserves the GitHub conclusions separately from the engineering decisions, including two coverage reports reconciled from the original exports.
