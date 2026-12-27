# SATP implementation conformance addendum

QRCS Corporation · 27 December 2026 · Handshake revision 2

This engineering record maps the [technical specification](../docs/pdf/satp_specification.pdf) and [formal manuscript](../docs/pdf/satp_formal.pdf) to the public [native source](https://github.com/QRCS-CORP/SATP/commit/46d4d2115faba11d2d81759c4436345aeab3a6b5). The [campaign register](../Assurance/campaign.json) identifies the exact source documents and PDFs by Git blob. QRCS retains authority for normative adoption.

## Supplied source documents

- `SATP Technical Specification.docx`: *Symmetric Authenticated Tunneling Protocol Specification*, QRCS-SATP-TS.
- `SATP Formal.tex`: *The Design and Analysis of the Symmetric Authenticated Tunneling Protocol*, John G. Underhill.
- `SATP Technology Integration.docx`: SATP Symmetric Transport Integration.
- `SATP Executive Summary.docx`: SATP product overview.

The revised specification covers the two-token exchange, record sequence reservation and checked frame interfaces. The formal manuscript analyzes the RCS-256 reference configuration. Its AES-GCM parameters describe the alternative profile, which remains outside the manuscript’s security analysis.

## Source-to-specification reconciliation

| Source/specification property | Cumulative implementation contract | Disposition |
|---|---|---|
| Clauses 4 and 8, key hierarchy | 2-byte domain, 4-byte branch, 12-byte device identity, 16-byte KID and 1,024 leaf keys | Credential encoding preserved |
| Clause 5, packet framing | 21-byte header and authenticated length including the tag | Annex D.1.34 and D.1.35 describe capacity-checked serialization and parsing |
| Clauses 6 and 7, establishment | Two messages establish the channel before the application decides admission | Verified for the native server with a separately implemented client |
| Clauses 7 and 8, record protection | RCS-256 or AES-256-GCM, strict sequence processing and a 60-second time window | Each profile has its own wire and runtime evidence |
| Clause 8, one-time leaves | Reserve one leaf and protect the monotonic state independently | The native core relies on the caller for persistent reservation |
| Clause 9, compromise | Single-use separation depends on custody and rollback protection | Leaf or branch compromise can affect historical traffic |
| Clause 10, conformance | Record source, configuration, dependency and results | The [catalogue](../Assurance/index.json) identifies Linux, Windows and macOS evidence for both profiles |
| Annex D, interface scope | Native public C interfaces | Commercial SDK roles, ABI consumers and wrappers remain separate |
| Annex G, recovery | Spent-leaf tracking, restart policy and revocation | Deployment evidence required |

## Record sequence and failure handling

The following rules apply to both cipher profiles. The revised specification covers transmit reservation. RX-TERM clarifies when the receiver may continue.

1. Serialize all transmissions on a connection, including close notifications. For an application record, `satp_encrypt_packet` validates the input, session state and sequence limit before reserving the next sequence number. If a precondition fails, discard the output.
2. The sender writes the next sequence number into the header and increments `txseq` **before** invoking the record cipher. The transport result does not determine whether that number has been consumed.
3. A failed transform erases the attempted record body and clears the output length and flag. Do not transmit this output. After a transform failure or an incomplete frame transmission, terminate the session. Never roll back the sequence, encrypt the record again or continue with the same session.
4. Advance the receive sequence and return a plaintext length only after authentication. Discard failed output.
5. For a protected error record, `satp_decrypt_error_message` returns true for an authenticated error. A false result with `satp_error_invalid_input` identifies rejection before transformation. A false result with `satp_error_cipher_auth_failure` identifies a failed transform. Both receive loops stop on an authenticated error or failed transform. A rejected error header can be ignored before the transform. Neither failure advances the sequence or delivers plaintext.

The relevant definitions are in [satp.c](../Source/SATP/satp.c), [client.c](../Source/SATP/client.c) and [server.c](../Source/SATP/server.c). RXC and RXS exercised a rejected sequence followed by a failed error transform on each cipher profile.

## SATP handshake revision 2

The public native implementation uses handshake revision 2. The device inventory, credential derivation profile, record header, cipher interface and commercial ABI 1.0 are unchanged. The prior handshake lacked a fresh server contribution. Revision 2 requires one independently generated 32-byte server token for every response. Entropy failure terminates the exchange without generating a protected response.

| Field | Revision 2 |
|---|---|
| Connect Request body | Existing fixed device key identity followed by the existing 32-byte client token |
| Connect Response body | 32-byte server token followed by the protected 32-byte validation hash and selected cipher tag |
| Handshake context | Fixed byte value 2, existing fixed-width cipher configuration string, complete key identity, client token and server token, in that order |
| Session expansion | Existing cSHAKE-256 directional expansion, with the complete revision-2 context as customization |
| Confirmation | Existing leaf and server validation secret framing, with the complete revision-2 context as message input |

The server initializes its directional state only after successful fresh-token generation. The client initializes matching state after receiving the complete response and authenticates the confirmation before declaring channel establishment. Both roles erase temporary leaf and key material. Error paths discard installed directional state. The application authentication callback continues to decide admission.

This is a two-message version boundary. Both endpoints must be upgraded together. No automatic downgrade or fallback to the earlier handshake is implemented. ABI cipher profile numbers continue to identify the cipher selection and do not negotiate the handshake revision. Credential provisioning configuration strings remain unchanged to avoid changing the existing credential hierarchy. The 21-byte header gives a 69-byte request and a 117-byte RCS or 101-byte AES-GCM response.

## Correspondence and approval

The [revision-2 model](../Assurance/PA04/satp_v2_freshness.spthy) represents the two fresh contributions and conditional record properties. The [residual model](../Assurance/Residual/residual.spthy) adds conditional directional secrecy, origin, identity binding, direction separation and single reservation. The provisioning, disclosure and freshness assumptions apply to the symbolic events. The native caller still controls persistent leaf use.

Annex D.1.3 describes unsuccessful decoding or authentication through the Boolean result. The protected error path also distinguishes the two failure classes through the output status. The formal manuscript’s *Failure Paths* section describes termination more generally. QRCS must confirm the distinction between rejecting the header before transformation and terminating after a failed transform when adopting the normative text. The manuscript’s RCS analysis remains profile-specific.

See the [acceptance decision](../Assurance/RELEASE_GATES.md) for the limits on dependency inheritance, commercial use and deployment recovery.
