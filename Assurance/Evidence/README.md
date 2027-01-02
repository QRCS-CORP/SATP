# SATP evidence guide

The public record follows the native library through channel establishment, protected traffic, rejection and shutdown. The [assessment](../README.md) explains the results. This guide shows how to check which version, job and archive support a claim.

## Account for the recorded jobs

| Job class | Count | What the record shows |
|---|---:|---|
| Successful GitHub jobs | 40 | Includes 37 product or analysis jobs and three standalone measurement controls. |
| Failed reporting steps | 2 | Each fault job passed ten checks. Reviewers recovered the [coverage measurements](../Runners/README.md#reconcile-coverage-from-retained-data) from its complete log and LLVM export. GitHub retained both failures. |
| Host refusals | 2 | The hosts lacked the required AVX-512 features. Neither reached compilation. Both archives document allocation only. |

The [catalogue](../index.json) therefore counts **42 measured jobs and 44 archives**. The original archive review verified 3,777,763 bytes by size, SHA-256 and ZIP integrity. The 20 residual archives account for 223 internal checksums. The two [transport archives](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122) and two [cleanup archives](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) add 26 each, for 275 verified payload digests. The other 20 archives have archive-level checks and discipline-specific records. QRCS holds the original archives separately from Git.

The [earlier source manifest](SOURCE-MANIFEST.json) describes the [14 December snapshot](https://github.com/QRCS-CORP/SATP/tree/27e2611b13b3ec6053a4e4695cbf10978cf480c1). All 51 entries match that tree. Use [SHA256SUMS](../SHA256SUMS) for the current publication. The historical test summaries and the original GitHub identities remain intact.

## Trace a result

1. Find the stable job ID in the catalogue. Match the source revision, profile, workflow and GitHub job to its archive.
2. Compare the original ZIP size and SHA-256 before extraction. Check its CRC and any internal checksum list.
3. For residual, transport and cleanup evidence, match the recorded environment to the job, source tree and applicable QSC revision. The [reproduction notes](../Runners/README.md) identify the coverage inputs and reporting exceptions.

The [acceptance decision](../RELEASE_GATES.md) defines the claims supported by this evidence. The repository manifest covers publication files and named inputs. Individual archive digests remain in the catalogue and register.

### Example of a reporting failure

The [RCS fault job](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927062) belongs to the first attempt of its run. Its ten individual outcomes, the failed reporting step and the recovered coverage answer different questions. Match job `161296927062` to artifact `17995639514` using the exact revision and attempt. Looking only at the newest attempt can hide earlier job IDs.

## Earlier engineering records

- [14 December core results](RESULTS.md) and [target logs](Logs/)
- [Integrated engineering qualification](../QPA-SATP-04.md) and [direct native profiles](../QPA-SATP-01.md)

These records retain their own revisions and counting units. They contribute no additional jobs to the campaign total. The original runtime archives include a complete set of 56 lifecycle verdicts per profile in `runtime.txt`. CTest truncates the embedded lifecycle output in `runtime.xml`. Use the XML for target counts and the full log for individual case names.

## Publication integrity

From the repository root, verify the [publication manifest](../SHA256SUMS) with `sha256sum -c Assurance/SHA256SUMS`. The [register checksum](../Residual/campaign.sha256) also permits a separate check of the campaign record.
