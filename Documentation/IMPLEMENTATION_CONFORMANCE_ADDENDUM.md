# SATP implementation conformance addendum

QRCS Corporation · 28 December 2026 · Handshake revision 2

This engineering record maps the [technical specification](../docs/pdf/satp_specification.pdf) and [formal manuscript](../docs/pdf/satp_formal.pdf) to the public [native source](https://github.com/QRCS-CORP/SATP/commit/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86). The [campaign register](../Assurance/campaign.json) identifies the exact source documents and PDFs by Git blob. For the public native profiles, QRCS adopts QRCS-SATP-TS revision 2 with the record rules below. These rules govern the interpretation of Annex D.1.3 and the *Failure Paths* passage of the accompanying analysis. The manuscript supplies the analytical argument. The specification and this addendum define interoperable behavior.

## Reading the evidence

The native implementation establishes a protected channel before application admission. The implementation review traced the exchange and the first record in each direction. The [runtime results](../Assurance/README.md#results-by-discipline) cover both cipher profiles. The [formal correspondence](#formal-correspondence) identifies the narrower model assumptions.

The critical distinction for an application is when rejection occurs. A complete error frame can be rejected before the transform under the rule below. After a failed authentication transform the receiver stops. The two fault jobs each passed ten checks. The [cleanup tests](../Assurance/Runners/README.md#automatic-client-cleanup) also observed automatic closure without another record attempt.

## Supplied source documents

- `SATP Technical Specification.docx`: *Symmetric Authenticated Tunneling Protocol Specification*, QRCS-SATP-TS.
- `SATP Formal.tex`: *The Design and Analysis of the Symmetric Authenticated Tunneling Protocol*, John G. Underhill.
- `SATP Technology Integration.docx`: SATP Symmetric Transport Integration.
- `SATP Executive Summary.docx`: SATP product overview.

The revised specification covers the two-token exchange, record sequence reservation and checked frame interfaces. The formal manuscript analyzes the RCS-256 reference configuration. Its AES-GCM parameters describe the alternative profile, which remains outside the manuscript’s security analysis.

## Source-to-specification reconciliation

| Source/specification property | Cumulative implementation contract | Disposition |
|---|---|---|
| Clauses 4 and 8, key hierarchy | 2-byte domain and 2-byte branch form a 4-byte SID. The DID is 12 bytes and the KID is 16 bytes. Each device holds 1,024 leaves. | Credential encoding preserved |
| Clause 5, packet framing | 21-byte header and authenticated length including the tag | Annex D.1.34 and D.1.35 describe capacity-checked serialization and parsing |
| Clauses 6 and 7, establishment | Two messages establish the channel before the application decides admission | Verified for the native server with a separately implemented client |
| Clauses 7 and 8, record protection | RCS-256 or AES-256-GCM, strict sequence processing and a 60-second time window | Each profile has its own wire and runtime evidence |
| Clause 8, one-time leaves | Reserve one leaf and protect the monotonic state independently | The native core relies on the caller for persistent reservation |
| Clause 9, compromise | Single-use separation depends on custody and rollback protection | Leaf or branch compromise can affect historical traffic |
| Clause 10, conformance | Record source, configuration, dependency and results | The [catalogue](../Assurance/index.json) identifies Linux, Windows and macOS evidence for both profiles |
| Annex D, interface scope | Native public C interfaces | Commercial SDK roles, ABI consumers and wrappers remain separate |
| Annex G, recovery | Spent-leaf tracking, restart policy and revocation | Deployment evidence required |

## Native sizes and record types

The SID consists of the domain and branch. The DID extends that prefix with a 2-byte epoch, 2-byte service and 4-byte device identifier. The KID appends a 4-byte leaf index. Callers reserve a leaf before connecting. The client reads the selected leaf and leaves durable progression to the caller.

The [size definitions](../Source/SATP/satp.h#L190-L221) distinguish the nominal 65,536-byte setting from the implemented maximum body of 65,557 bytes, including the tag. The complete frame adds a 21-byte header.

| Profile | Maximum plaintext | Tag | Maximum frame |
|---|---:|---:|---:|
| RCS-256 | 65,525 | 32 | 65,578 |
| AES-256-GCM | 65,541 | 16 | 65,578 |

The [client helper](../Source/SATP/client.c#L364) and [network error function](../Source/SATP/satp.c#L1356) share the pre-session encoding. Its 22 bytes carry the error flag, a one-byte body length, the reserved error sequence, UTC and a single status byte. This notice conveys no authenticated instruction. The [established close path](../Source/SATP/satp.c#L248-L273) uses a protected status under flag `0xFF`. The enumeration also declares `0x03`, which this path does not emit.

## Record sequence and failure handling

The following rules apply to both cipher profiles. The revised specification covers transmit reservation. RX-TERM clarifies when the receiver may continue.

1. Serialize all transmissions on a connection, including close notifications. For an application record, `satp_encrypt_packet` validates the input, session state and sequence limit before reserving the next sequence number. If a precondition fails, discard the output.
2. The sender writes the next sequence number into the header and increments `txseq` **before** invoking the record cipher. The transport result does not determine whether that number has been consumed.
3. A failed transform erases the attempted record body and clears the output length and flag. Do not transmit this output. After a transform failure or an incomplete frame transmission, terminate the session. Never roll back the sequence, encrypt the record again or continue with the same session.
4. Advance the receive sequence and return a plaintext length only after authentication. Discard failed output.
5. For a protected error record, `satp_decrypt_error_message` returns true for an authenticated error. A false result with `satp_error_invalid_input` identifies rejection before transformation. A false result with `satp_error_cipher_auth_failure` identifies a failed transform. Both receive loops stop on an authenticated error or failed transform. A rejected error header can be ignored before the transform. Neither failure advances the sequence or delivers plaintext.

The relevant definitions are in [satp.c](../Source/SATP/satp.c), [client.c](../Source/SATP/client.c) and [server.c](../Source/SATP/server.c). RXC and RXS exercised a rejected sequence followed by a failed error transform on each cipher profile. The receiver stops plaintext delivery. The optional server disconnect callback still runs before slot release. The client sender must return cooperatively before its owner can join the worker and release the connection.

A failed server receive-buffer resize ends the worker before any further read. The [transport regression](../Assurance/Residual/transport_regression.c) checks the read count, delivery count, disconnect and slot release. A second case checks the entire pre-session error frame for both profiles.

After an unsuccessful application authentication request or response, the native client automatically closes the transport and disposes the connection without issuing a close notification. The [TR-03 fixture](../Assurance/Residual/cleanup_regression.c) measures failed request transforms and incomplete request writes through both IPv4 and IPv6 client entry points, on both cipher profiles. The reserved transmit sequence is retained until disposal. There is no subsequent record attempt.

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

## Normative interpretation of Annex D.1.3

The caller supplies a complete, readable frame and valid output and session pointers. The native receive loop first checks the transport framing and dispatches the packet by flag. Only a complete protected error record that reaches `satp_decrypt_error_message` is eligible for the following exception to the general termination language in *Failure Paths*.

| Result | Required action in the established session |
|---|---|
| False with `satp_error_invalid_input` before transformation | Discard the rejected record without changing the receive sequence, invoking the record cipher or delivering plaintext. The receiver may continue. |
| False with `satp_error_cipher_auth_failure` after a transform attempt | Discard the output and terminate the session. Leave the receive sequence unchanged. No retry or further use of this receive state is permitted. |
| True | Consume one receive sequence and terminate on the authenticated peer error. The status reports the decoded error or the invalid-request fallback. |

The exception excludes incomplete frames, invalid outer lengths, unknown record types and rejected application data. The Boolean result distinguishes authenticated peer status from a locally detected failure. The [decoder](../Source/SATP/satp.c#L327), [client](../Source/SATP/client.c#L247) and [server](../Source/SATP/server.c#L300) implement this rule. The retained RXC and RXS checks in `V2-FAULT-RCS` and `V2-FAULT-AES` cover both roles.

## Formal correspondence

| Model event or assumption | Native contract and evidence |
|---|---|
| Fresh contributions and confirmation | [Key exchange](../Source/SATP/kex.c#L111) encodes a 106-byte context in the order specified above. The client verifies the confirmation before accepting the response. The [revision-2 model](../Assurance/PA04/satp_v2_freshness.spthy) includes honest reachability and session separation. |
| Directional keys and admission | Client transmit corresponds to server receive and conversely. The [residual model](../Assurance/Residual/residual.spthy) distinguishes the two directions, device and branch identities, and disclosure events. Native admission checks the device identity and requires the application callback to approve the credential before delivery. |
| Reservation and failure | The model consumes one provisioned entry per reservation. A deployment must persist that decision and prevent rollback. Native regression supplies the receive-failure evidence. The symbolic lemmas assume ideal primitives and do not model transport errors, clocks or durable storage. |

The seven revision-2 lemmas and eight residual lemmas retain their own witnesses and disclosure assumptions. The reference manuscript analyzes RCS-256 only. The AES-GCM profile uses the same native error contract and retains its separate implementation evidence.

See the [acceptance decision](../Assurance/RELEASE_GATES.md) for the limits on dependency inheritance, commercial use and deployment recovery.
