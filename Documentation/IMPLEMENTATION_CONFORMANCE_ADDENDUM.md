# SATP implementation conformance addendum — 14 December 2026

**Status:** engineering reconciliation record, not a replacement for the owner-approved SATP Technical Specification or formal analysis. This addendum is based on the source present after SATP-11R and the supplied documentation package.

## Supplied source documents

- `SATP Technical Specification.docx`: *Symmetric Authenticated Tunneling Protocol Specification*, QRCS-SATP-TS.
- `SATP Formal.tex`: *The Design and Analysis of the Symmetric Authenticated Tunneling Protocol*, John G. Underhill.
- `SATP Technology Integration.docx`: SATP Symmetric Transport Integration.
- `SATP Executive Summary.docx`: SATP product overview.

The Technical Specification describes the wire protocol and earlier source baseline; its Annex A function inventory and optional cipher qualification notes predate the SDK/ABI development program. The formal manuscript explicitly analyzes the **RCS-256** reference instantiation and states that its AES-GCM alternative is outside the analysis. This distinction must be preserved in publication and licensing.

## Source-to-specification reconciliation

| Source/specification property | Cumulative implementation contract | Disposition |
|---|---|---|
| Clauses 4, 8; key hierarchy | 2-byte domain, 4-byte branch, 12-byte device identity, 16-byte KID, 1,024 pre-derived leaf keys | Reconciled; native credential wire encoding unchanged |
| Clause 5; packet framing | Fixed 21-byte header; authenticated message length includes tag; checked buffer-capacity API introduced after technical-spec edition | Specification Annex D needs checked-API addendum; wire format unchanged |
| Clauses 6-7; connection establishment | Two-message symmetric channel establishment, then separately enforced application authentication callback | Reconciled; not the older multi-phase Connect/Exchange/Establish guide |
| Clauses 7-8; record protection | RCS-256 default; separately compiled AES-256-GCM alternative; strict sequence processing; timestamp window ±60 seconds | RCS formal analysis does **not** automatically apply to AES-GCM configuration |
| Clause 8; one-time leaves | SDK credential manager advances independently trusted monotonic revision before releasing one reserved leaf | External counter provider required; no production backend qualified |
| Clause 9; compromise properties | Single-use leaf separation under custody/rollback assumptions; no unconditional perfect forward secrecy | Supported wording only; historical traffic can be at risk after leaf/branch compromise |
| Clause 10; conformance | Source/profile/QSC pin and reproducible executed test logs required | This package has partial Linux software evidence; no general platform certification |
| Annex D; public API inventory | Native checked-frame APIs, SDK role APIs, ABI 1.0 and language wrappers were added after source inventory | Spec needs owner-approved revision to list additive interfaces separately |
| Annex G; recovery | Server-side spent-leaf tracking and operational identity revocation are external deployment responsibilities | Production admission/replay policy remains unqualified |

## Formal-analysis traceability and limitations

The uploaded formal manuscript's statements about the device-leaf/nonce derivation and replay assumptions can inform the RCS security argument. The package does **not** assert machine-checked proof, peer review, independent cryptanalysis or proof of a hardware-backed lifecycle. Review of the exact current native record path, both profiles' construction, compromise cases, and provider assumptions remains a formal release criterion.

## Required publication edits before acceptance

1. Update the specification's source-revision and API inventory tables to distinguish native protocol functions from SDK/ABI functions and note the checked-frame APIs.
2. State separately the RCS and AES-GCM packet size/nonce/tag parameters and which conformance tests were executed, without implying that the RCS formal manuscript covers GCM.
3. Do not claim public-key-style perfect forward secrecy, constant-time execution on untested ISAs, unconditional replay prevention across server restarts, FIPS certification, or a hardware-trusted counter by default.
4. Identify exact QSC revision, its configured round-count variant and each platform/compiler/ISA build used for evidence.
5. Submit the updated document and formal analysis for owner approval and independent cryptographic review prior to public assurance or commercial-release claims.
