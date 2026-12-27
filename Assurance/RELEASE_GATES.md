# SATP public assurance and release gates

**Disposition (26 December 2026):** scoped public evidence accepted under QRCS-PSAAS-1.1. All 20 planned public hosted jobs are verified and retained at their recorded baselines. Full public qualification remains blocked by the mandatory requirements below; commercial-only qualification is separate. See the [assurance overview](README.md) and [evidence catalogue](index.json).

| Area | Acceptance disposition |
|---|---|
| Scheduled public execution and evidence integrity | Scoped accepted. All scheduled jobs accounted for; original artifact digests and final public documentation integrity are traceable. |
| Source and design | Revision-2 F04 technical remediation verified, F05 sequence and terminal-send contract reconciled; owner-approved normative specification adoption, full applicable function-level source review and broader design acceptance remain required. |
| Runtime, static and thread analysis | Scoped passed for recorded workloads. H-03 synchronized clean TSan control, H-04 CodeQL known-defect control, H-05 independently uncovered-line control and H-10 solver compatibility disposition remain required. |
| Coverage and lifecycle | Original coverage criteria met; conservative revision-2 branch coverage below required threshold. Concurrent independent authenticated sessions, pause/resume and terminal transform failure paths remain open; unchanged denominators retained. |
| Formal and leakage analysis | Selected bounded decoder, statistical timing, relational binary fixture and seven revision-2 symbolic results accepted within their measured scope. Direct key secrecy, KCI/UKS, concrete directional key/nonce properties and wider state/compromise verification remain open. |
| QSC inheritance | Exact external pin and matching configurations only; later AES hardening evidence, broader RCS design and untested release ISA scope not inherited. Applicable dependency release acceptance remains required. |
| Platforms and independent endpoint | Historical Linux/Windows/macOS profile evidence, revised Linux x64 scalar targeted evidence; independent authenticated endpoint and remaining applicable revised platform/ISA scope are open. |
| Trust and recovery | Protected key custody, independently trusted monotonic state, end-to-end interruption/rollback recovery and production admission/revocation policy require deployment-specific qualification. |
| Private SDK | Commercial-only hosted qualification deferred; no private execution or commercial acceptance recorded by this public package. |
| Licensing | The public library is distributed under QRCS-PREL. Commercial distribution and production use require separate QRCS authorization. |

The owner authorized publication and scoped evidence acceptance. This disposition does not remove mandatory outstanding gates or authorize full acceptance. No additional product tests or private execution are part of PA-05.
