# SATP implementation conformance addendum — 14 December 2026; revised 26 December 2026

**Status:** engineering reconciliation record, not a replacement for the owner-approved SATP Technical Specification or formal analysis. The original addendum was based on the source present after SATP-11R and the supplied documentation package; the 26 December revision reconciles the evaluated revision-2 native implementation and its hosted results. See the [public assurance overview](../Assurance/README.md) for exact commits and [evidence catalogue](../Assurance/index.json) for provenance.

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
| Clause 10; conformance | Source/profile/QSC pin and reproducible executed test logs required | Historical Windows/Linux/macOS evidence and revised Linux x64 scalar targeted evidence; certification and further platform qualification are separate |
| Annex D; public API inventory | Native checked-frame APIs, SDK role APIs, ABI 1.0 and language wrappers were added after source inventory | Spec needs owner-approved revision to list additive interfaces separately |
| Annex G; recovery | Server-side spent-leaf tracking and operational identity revocation are external deployment responsibilities | Production admission/replay policy remains unqualified |

## Record sequence and failure handling

This clarification applies to the RCS and AES-GCM implementations reviewed on 26 December 2026. It corrects the description of transmit sequence advancement after a successful send in the Technical Specification. The wire encoding is unchanged.

1. Serialize all transmissions on a connection, including close notifications. For an application record, `satp_encrypt_packet` validates the input, session state and sequence limit before reserving the next sequence number. If a precondition fails, discard the output.
2. The sender writes the next sequence number into the header and increments `txseq` **before** invoking the record cipher. The transport result does not determine whether that number has been consumed.
3. A failed transform erases the attempted record body and clears the output length and flag. Do not transmit this output. After a transform failure or an incomplete frame transmission, terminate the session. Never roll back the sequence, encrypt the record again or continue with the same session.
4. The receiver advances `rxseq` and returns a plaintext length only after the expected record authenticates. Discard failed output. This rule applies within a session. Revision 2 supplies the independently generated server contribution described below; the F04 remediation is verified within the targeted native and symbolic scopes. Wider concurrent-session, restart and recovery obligations remain.

The implementation reference is `Source/SATP/satp.c`, functions `satp_encrypt_packet` and `satp_decrypt_packet`. The SDK sender in `Source/SDK/native.c` is borrowed during the callback on its authorized thread. Sender invalidation does not by itself establish transport shutdown. The caller must follow the terminal failure rule.

## SATP handshake revision 2

The native proof of concept and SDK use the same revised handshake. The device inventory, credential derivation profile, record header, cipher interface and commercial ABI 1.0 are unchanged. The prior handshake lacked a fresh server contribution. Revision 2 requires one independently generated 32-byte server token for every response. Entropy failure terminates the exchange without generating a protected response.

| Field | Revision 2 |
|---|---|
| Connect Request body | Existing fixed device key identity followed by the existing 32-byte client token |
| Connect Response body | 32-byte server token followed by the protected 32-byte validation hash and selected cipher tag |
| Handshake context | Fixed byte value 2, existing fixed-width cipher configuration string, complete key identity, client token and server token, in that order |
| Session expansion | Existing cSHAKE-256 directional expansion, with the complete revision-2 context as customization |
| Confirmation | Existing leaf and server validation secret framing, with the complete revision-2 context as message input |

The server initializes its directional state only after successful fresh-token generation. The client initializes matching state after receiving the complete response and authenticates the confirmation before declaring channel establishment. Both roles erase temporary leaf and key material. Error paths discard installed directional state. The application authentication callback continues to decide admission.

This is a two-message version boundary. Both endpoints must be upgraded together. No automatic downgrade or fallback to the earlier handshake is implemented. ABI cipher profile numbers continue to identify the cipher selection and do not negotiate the handshake revision. Credential provisioning configuration strings remain unchanged to avoid changing the existing credential hierarchy. This addendum distinguishes the base specification from the revised implementation pending normative specification adoption.

The revision does not make the provisioned key inventory reusable, establish unconditional forward secrecy or replace deployment custody and rollback controls. Four targeted native jobs and the revision-2 formal job passed on their recorded baselines. The seven verified model lemmas include server-session separation. Earlier exchange-dependent results retain their original baseline; independent endpoint conformance, broader state/coverage and formal properties remain qualification obligations.

## Formal-analysis traceability and limitations

The uploaded formal manuscript's statements about the device-leaf/nonce derivation and replay assumptions can inform the RCS security argument. The earlier manuscript analysis is separate from the versioned symbolic model and its retained proof records. The package does **not** assert a concrete cryptographic proof, peer review, independent cryptanalysis or proof of a hardware-backed lifecycle. The bounded revision-2 model and its seven verified lemmas are documented in the public assurance overview. Broader review of both profiles' concrete directional keys and nonce construction, direct key secrecy, KCI/UKS, compromise cases and provider assumptions remains a formal release criterion.

## Remaining normative specification and full-acceptance work

1. Update the specification's source-revision and API inventory tables to distinguish native protocol functions from SDK/ABI functions and note the checked-frame APIs.
2. State separately the RCS and AES-GCM packet size/nonce/tag parameters and which conformance tests were executed, without implying that the RCS formal manuscript covers GCM.
3. Do not claim public-key-style perfect forward secrecy, constant-time execution on untested ISAs, unconditional replay prevention across server restarts, FIPS certification, or a hardware-trusted counter by default.
4. Identify exact QSC revision, its configured round-count variant and each platform/compiler/ISA build used for evidence.
5. Submit the updated document and formal analysis for owner approval and independent cryptographic review prior to full protocol or commercial-release acceptance. Scoped public evidence publication records the implemented contract and evaluated boundaries.
