# SATP hosted evidence and reproduction

The [catalogue](../index.json) identifies the exact workflow revision, host, job and artifact for each result. Review the recorded inputs at their execution commits. The [register](../campaign.json) records the source tree, dependency, compiler, profile, expected observations and allocation history. No job remains eligible for dispatch under the completed plan.

| Workflow | Evidence scope |
|---|---|
| [PA-03 native](../../.github/workflows/satp-pa-native.yml) | Original scalar runtime, thread, static and fuzz matrix |
| [PA-03 CodeQL](../../.github/workflows/satp-pa-codeql.yml) | macOS scalar functionality and CodeQL |
| [PA-03 formal](../../.github/workflows/satp-pa-formal.yml) | CBMC framing and the original symbolic model |
| [PA-03 analytical](../../.github/workflows/satp-pa-analytical.yml) | Dudect timing and BINSEC binary fixture |
| [PA-04 targeted](../../.github/workflows/satp-pa04-targeted.yml) | Revision-2 native exchange, live sessions, memory and thread instrumentation |
| [PA-04 formal](../../.github/workflows/satp-pa04-formal.yml) | [Revision-2 model](../PA04/satp_v2_freshness.spthy) |
| [Public residual qualification](../../.github/workflows/satp-public-residual.yml) | Hosted controls, [residual model](../Residual/residual.spthy), terminal failures, independent client and platform profiles |

The original lifecycle fixture uses the earlier response size. The [revision-2 fixture](../PA04/kex_v2.c) and residual workloads have separate identities. The local [Linux](run_linux.sh) and [Windows](run_windows.ps1) scripts describe earlier engineering entry points. Live workloads use a fixed listener port and disposable credentials.

## Residual provenance

The [main run](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615) retains a failed GitHub conclusion. The following dispositions preserve the original records.

- Both V2-FAULT jobs completed all ten checks. Reporting stopped because the expected line count omitted the new condition in each receive loop. The corrected calculation uses the original LLVM exports and counts all three added lines. No executable was run again.
- The original AVX-512 hosts lacked required CPU features. The [RCS](https://github.com/QRCS-CORP/SATP/actions/runs/52162507727) and [AES-GCM](https://github.com/QRCS-CORP/SATP/actions/runs/52162502497) allocations each ran their workload once on a compatible CPU.
- The first macOS ARM64 RCS allocation ended before runner assignment. Only that unstarted job received a retry. Carried-forward records with unchanged timestamps and runner identity add no observations.

## Reconcile coverage from retained data

Use the [reporting script](../Residual/coverage.py) at the publication revision. Its recovery input comprises the four original archives for RUNTIME-RCS, RUNTIME-AES-GCM, PA04-RUNTIME-RCS and PA04-RUNTIME-AES-GCM, each named by numeric artifact ID with a `.zip` extension. The catalogue retains the pre-RX-TERM file counts required for reconstruction.

The recovery operation reconstructs the masks in the register. Compare each V2-FAULT archive’s original `coverage.json` with the matching mask and the register’s observed results. All six production files must match. The line numerator credits only measured additions to the conservative prior count. The branch calculation adds only newly observed outcomes. The [acceptance decision](../RELEASE_GATES.md) applies to these measured configurations.
