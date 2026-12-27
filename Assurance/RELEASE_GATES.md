# SATP public acceptance decision

QRCS Corporation · 27 December 2026 · QRCS-PSAAS-1.1 · PA-05

**Scoped acceptance granted.** QRCS accepts the published engineering evidence for the public native C implementation, including the revision-2 exchange and RX-TERM receive handling. The frozen public execution plan and publication are complete. All 38 job records have a disposition. No public job is pending.

The [campaign register](campaign.json) identifies the [production revision](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5), source tree, dependency pin and individual measurements. Earlier observations apply at their recorded revisions. The repository owner authorized scoped acceptance and publication. Technical review comprised one assistant review with a separate challenge pass. QRCS retains authority for normative approval and risk decisions. No waiver was granted.

## Acceptance decisions

| ID | Disposition | Decision and evidence |
|---|---|---|
| R-01 · Protocol and design | Scoped acceptance, normative decision open | The two fresh contributions, context, confirmation and transmit reservation agree with the revised specification. The residual model covers conditional origin, identity binding and directional secrecy under its assumptions. QRCS must approve the exact normative text and reconcile the manuscript’s general termination rule with pre-transform rejection of protected error headers. See the [conformance record](../Documentation/IMPLEMENTATION_CONFORMANCE_ADDENDUM.md). |
| R-02 · Source | Accepted for the reviewed core | The register covers 99 definitions and ten headers. RX-TERM stops both receive loops on a failed protected error transform. Both profiles verified rejection before transformation, terminal failure, unchanged sequence and zero delivery. |
| R-03 · Hosted controls and analysis | Accepted for the recorded tools and claims | H-03, H-04 and H-05 met their control criteria. H-10 demonstrated the supported Tamarin and Maude pair, a reachable trace, positive secrecy and the expected negative result. Eight residual lemmas verified. The historical solver warning stays attached to its original results. |
| R-04 · QSC inheritance | Partial, dependency decision open | The 59-file comparison matches 58 blobs. QRCS must confirm evidence applicable to the pinned AES implementation, RCS design and release configurations. A later AES revision receives no inherited credit. The QSC wakeup diagnostic remains recorded with the dependency. |
| R-05 · Runtime, coverage and interoperability | Accepted for the measured configurations | Both ciphers met the line and branch targets. The independent client exercised a native server, overlapping sessions, pause, resume and shutdown. Results cover Linux scalar and accelerated profiles, Windows x64 and both macOS architectures. |
| R-06 · Commercial interfaces | Deferred | Private execution and commercial SDK acceptance remain separate. |
| R-07 · Deployment | Deployment-specific | Production operators must establish protected custody, independent monotonic state, interruption and rollback recovery, and admission and revocation policy. Loopback results confer no deployment approval. |

## Qualification boundary

Full protocol qualification remains blocked by R-01 and R-04. R-07 remains a condition for the intended deployment. The frozen public plan contains no additional execution for these decisions. QRCS holds the remaining approvals. The measured scope and original acceptance thresholds are unchanged.

The [assurance overview](README.md) explains the results. The [evidence catalogue](index.json) preserves the GitHub conclusions separately from the engineering decisions, including two coverage reports reconciled from the original exports.
