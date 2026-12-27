# Public SATP assurance evidence

The [public assurance catalogue](../index.json) is the durable index of the 20 accepted public hosted jobs and their individual result records. It identifies each immutable source commit, workflow, GitHub Actions run and job, artifact ID, size and SHA-256. The original public Actions archive bytes (20 archives, 2,458,144 bytes) were checked against the hosted digests and ZIP CRCs and retained in QRCS-controlled evidence custody. All 20 artifacts were available at the publication review date (26 December 2026). GitHub artifact downloads remain subject to their retention period and access requirements; the published result and digest records remain usable for provenance.

The [assurance overview](../README.md) interprets the results and scope; the [release gates](../RELEASE_GATES.md) identify outstanding acceptance obligations. Private SDK material is not redistributed here.

## Earlier source baselines

- [14 December public-core results](RESULTS.md), including the original [target logs](Logs/) and QSC archive digest.
- [Integrated engineering qualification](../QPA-SATP-04.md) and [direct native profile record](../QPA-SATP-01.md), with their corresponding revisions.

Registered CTest targets, named groups, hosted jobs and analytical observations are distinct measurement units. Earlier tests retain their original source/profile identity; they are not counted as current revision-2 executions or added to the accepted campaign job count.

## Integrity

From the repository root, run `sha256sum -c Assurance/SHA256SUMS` against the final publication files and selected unchanged revision-2 reproduction inputs. For a downloaded Actions artifact, compare its ZIP bytes and SHA-256 against the exact job entry in the catalogue before interpreting its internal files. This manifest does not replace the separate archive digests.
