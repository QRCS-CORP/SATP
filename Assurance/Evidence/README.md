# SATP public evidence custody

The [catalogue](../index.json) records 40 job outcomes and two separate AVX-512 host refusals. On 28 December 2026 the review retrieved all 42 original GitHub archives and verified 3,385,257 bytes against their sizes, SHA-256 digests and ZIP CRCs. The 20 residual archives contain 223 checksummed payload files. The two [transport archives](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) contain 26 more. The remaining 20 archives have archive-level checks and discipline-specific records.

The original 38 measurements retain their GitHub conclusions. The two historical coverage reporting failures have complete workload logs and LLVM exports. The [execution notes](../Runners/README.md) explain their reconstruction. The two new jobs passed independently.

The [earlier source manifest](SOURCE-MANIFEST.json) describes the [14 December snapshot](https://github.com/QRCS-CORP/SATP/tree/27e2611b13b3ec6053a4e4695cbf10978cf480c1). All 51 entries match that tree. Use [SHA256SUMS](../SHA256SUMS) for the current publication. The historical test summaries and the original GitHub identities remain intact.

## Trace a result

1. Find the stable job ID in the catalogue. Match the source revision, profile, workflow and GitHub job to its archive.
2. Compare the original ZIP size and SHA-256 before extraction. Check its CRC and any internal checksum list.
3. For residual and transport evidence, match the recorded environment to the job, source tree and applicable QSC revision. The [reproduction notes](../Runners/README.md) identify the coverage inputs and reporting exceptions.

The [acceptance decision](../RELEASE_GATES.md) defines the claims supported by this evidence. The repository manifest covers publication files and named inputs. Individual archive digests remain in the catalogue and register.

## Earlier engineering records

- [14 December core results](RESULTS.md) and [target logs](Logs/)
- [Integrated engineering qualification](../QPA-SATP-04.md) and [direct native profiles](../QPA-SATP-01.md)

These records retain their own revisions and counting units. They contribute no additional jobs to the campaign total. The original runtime archives include a complete set of 56 lifecycle verdicts per profile in `runtime.txt`. CTest truncates the embedded lifecycle output in `runtime.xml`. Use the XML for target counts and the full log for individual case names.

## Publication integrity

From the repository root, verify the [publication manifest](../SHA256SUMS) with `sha256sum -c Assurance/SHA256SUMS`. The [register checksum](../Residual/campaign.sha256) also permits a separate check of the campaign record.
