# SATP public protocol documentation

This directory contains original, author-supplied research documents alongside the implementation-conformance addendum produced during the SATP-02/SATP-11 review.

- `SATP Technical Specification.docx`: source design and wire-format description.
- `SATP Executive Summary.docx`: introductory protocol literature.
- `SATP Technology Integration.docx`: integration background.
- `SATP Formal.tex`: author-supplied formal-analysis manuscript; publication/peer-review acceptance has not been established.
- `IMPLEMENTATION_CONFORMANCE_ADDENDUM.md`: source/current-implementation differences and outstanding proof conditions.

The **current `Source/SATP/*.h` headers** define implemented API capacities, status behavior and profile choices. Claims about absolute forward secrecy, under-one-millisecond latency or embedded minimum footprints are not independently established by this public release. Reconcile documentation before citing such claims as qualified results.

The separate private SATPE project contains the enterprise SDK operational manual and its provider-specific qualification material.
