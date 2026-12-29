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

## Transport regression

The [public workflow](https://github.com/QRCS-CORP/SATP/blob/7df0a507b669a5bd8f110dd89dedf419875d1dd3/.github/workflows/satp-transport.yml) ran once on the [reviewed commit](https://github.com/QRCS-CORP/SATP/commit/7df0a507b669a5bd8f110dd89dedf419875d1dd3). It built only the native library and the [two-case fixture](../Residual/transport_regression.c) under Clang 18 with address, undefined-behavior and leak checks. The fixture simulates an established channel and exercises the server's native admission, receive and cleanup logic over local socket pairs. The legacy client case reads through end of stream to check the entire error frame. These checks have different assertions from LF51 and LF55.

The [RCS job](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122/job/162228952111) and [AES-GCM job](https://github.com/QRCS-CORP/SATP/actions/runs/52442559122/job/162228951731) each retained the source identities, build commands, diagnostics, result log, binary digest, raw profile, JSON and LCOV exports and payload checksums. The workflow lives at its recorded execution revision. Publication does not start another execution.

## Residual provenance

The [main run](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615) retains a failed GitHub conclusion. The following dispositions preserve the original records.

- Both V2-FAULT jobs completed all ten checks. Reporting stopped because the expected line count omitted the new condition in each receive loop. The corrected calculation uses the original LLVM exports and counts all three added lines. No executable was run again.
- The original AVX-512 hosts lacked required CPU features. The [RCS](https://github.com/QRCS-CORP/SATP/actions/runs/52162507727) and [AES-GCM](https://github.com/QRCS-CORP/SATP/actions/runs/52162502497) allocations each ran their workload once on a compatible CPU.
- The first macOS ARM64 RCS allocation ended before runner assignment. Only that unstarted job received a retry. Carried-forward records with unchanged timestamps and runner identity add no observations.

## Reconcile coverage from retained data

For the original RX-TERM result, run the [reporting script](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/Residual/coverage.py) in a checkout of [391c333](https://github.com/QRCS-CORP/SATP/commit/391c333385f197dfcf42281d9df176c64f796324). Its recovery input comprises the four original archives for RUNTIME-RCS, RUNTIME-AES-GCM, PA04-RUNTIME-RCS and PA04-RUNTIME-AES-GCM, each named by numeric artifact ID with a `.zip` extension. The catalogue retains the pre-RX-TERM file counts required for reconstruction.

The recovery operation reconstructs the masks in the register. Compare each V2-FAULT archive’s original `coverage.json` with the matching mask and the register’s observed results. All six production files must match. The line numerator credits only measured additions to the conservative prior count. The branch calculation adds only newly observed outcomes.

For the transport update, use the [coverage reconciliation script](../Residual/transport_coverage.py) from the repository root with Git history that includes `391c333`. Place the original V2-FAULT archives in `archives/17995639514.zip` and `archives/17997001070.zip`. Verify the ZIP digests in the [catalogue](../index.json). Extract the two new exports from artifact `18111771847` into `RCS/` and from `18110869753` into `AES-GCM/`.

```sh
python3 -B Assurance/Residual/transport_coverage.py RCS RCS/coverage.json RCS/coverage.lcov archives
python3 -B Assurance/Residual/transport_coverage.py AES-GCM AES-GCM/coverage.json AES-GCM/coverage.lcov archives
```

The script checks the source identities, old masks, additional RX-TERM outcomes and every projected branch coordinate. It removes the two superseded client predicates, clears prior credit for the server resize failure and requires a new hit. For each file it checks the LCOV LF and LH values against LLVM JSON and uses line entries to verify the changed statements. LLVM lists macro definitions separately in LCOV. These entries contribute no extra line credit. The full LLVM denominator applies.

The conservative line calculation carries forward all 116 prior misses per profile. The old client helper contributed 17 executable lines and the new helper contributes three. The server adds five counted lines. Both profiles executed all eight replacement and added lines. The [register](../campaign.json) records the calculation under `transport_review.coverage`.
