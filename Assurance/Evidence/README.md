# SATP public evidence custody

The [catalogue](../index.json) links 38 job results to 38 measurement archives. Two further archives document AVX-512 host refusals before compilation. The [register](../campaign.json) preserves the allocations, failed reporting steps, recovery decisions and original conclusions.

At the 27 December 2026 review, all 40 GitHub archives were available. The review matched 2,989,042 bytes to the recorded sizes and SHA-256 digests and verified each ZIP CRC. The 20 archives from residual execution contain 223 payload files verified against their internal checksums. QRCS retains the original evidence separately from expiring GitHub downloads.

## Trace a result

1. Find the stable job ID in the catalogue. Match the source revision, profile, workflow and GitHub job to its archive.
2. Compare the original ZIP size and SHA-256 before extraction. Check its CRC and any internal checksum list.
3. For residual evidence, match the recorded environment to the job, source tree and applicable QSC revision. The [reproduction notes](../Runners/README.md) identify the coverage inputs and reporting exceptions.

The [acceptance decision](../RELEASE_GATES.md) defines the claims supported by this evidence. The repository manifest covers publication files and named inputs. Individual archive digests remain in the catalogue and register.

## Earlier engineering records

- [14 December core results](RESULTS.md) and [target logs](Logs/)
- [Integrated engineering qualification](../QPA-SATP-04.md) and [direct native profiles](../QPA-SATP-01.md)

These records retain their own revisions and counting units. They contribute no additional jobs to the 38-job plan.

## Publication integrity

From the repository root, verify the [publication manifest](../SHA256SUMS) with `sha256sum -c Assurance/SHA256SUMS`. The [register checksum](../Residual/campaign.sha256) also permits a separate check of the campaign record.
