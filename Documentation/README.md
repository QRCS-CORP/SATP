# SATP protocol documentation

For a review of the tested protocol, start with the [assessment](../Assurance/README.md). Both measured profiles passed the targeted transport and cleanup checks. The [evidence guide](../Assurance/Evidence/README.md) distinguishes the earlier live tests from the revision-2 results. The [acceptance conditions](../Assurance/RELEASE_GATES.md) identify the operational decisions a deployment still requires.

Use the [revision-2 specification](../docs/pdf/satp_specification.pdf) with the [implementation addendum](IMPLEMENTATION_CONFORMANCE_ADDENDUM.md) for the native wire and lifecycle contracts. Both peers select the same cipher and handshake revision. The [formal manuscript](../docs/pdf/satp_formal.pdf) analyzes the RCS-256 reference profile. The [assurance catalogue](../Assurance/index.json) records AES-GCM measurements separately.

The authoring sources are [SATP Technical Specification.docx](SATP%20Technical%20Specification.docx) and [SATP Formal.tex](SATP%20Formal.tex). The [executive summary](SATP%20Executive%20Summary.docx) and [integration guide](SATP%20Technology%20Integration.docx) supply background.

The [native headers](../Source/SATP/) specify capacities and lifetimes. The native client borrows the selected credential. Applications must reserve each leaf durably before use and implement recovery outside the core. See [acceptance conditions](../Assurance/RELEASE_GATES.md) for the boundaries on deployment and reliance on QSC.
