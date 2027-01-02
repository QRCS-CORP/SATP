# SATP measurement methods and reporting exceptions

**The public campaign is complete.** The procedures below explain the original measurements and how QRCS reconciled the saved outputs. No selection remains eligible for execution.

| Question | Record to use |
|---|---|
| Which checks passed? | Use the verdicts for the exact job and attempt. For example, both fault jobs completed ten checks before reporting failed. |
| Was coverage sufficient? | The [reconstruction](#reconcile-coverage-from-retained-data) retained prior misses and included the observed changes. Both profiles met the line and branch targets. |
| What did the last jobs exercise? | The [transport](#transport-regression) and [cleanup](#automatic-client-cleanup) checks exercised failure handling. Four and eight group executions passed respectively. |

The [catalogue](../index.json) identifies the exact workflow revision, host, job and artifact for each result. Review the recorded inputs at their execution commits. The [register](../campaign.json) records the source tree, dependency, compiler, profile, expected observations and allocation history. The [acceptance decision](../RELEASE_GATES.md) sets the limits on reuse.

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

## Automatic client cleanup

The [TR-03 workflow](https://github.com/QRCS-CORP/SATP/blob/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86/.github/workflows/satp-cleanup.yml) ran once on [ead4c67](https://github.com/QRCS-CORP/SATP/commit/ead4c6709e3c99b7ffe7dd37aa81197d0a29fb86) with the two measured Linux scalar profiles. It built only the native library and [cleanup fixture](../Residual/cleanup_regression.c). Each job completed four separate checks of automatic closure and disposal with sanitizers and retained the coverage exports, tool identities, build commands, binary digest, verdict log and payload checksums. The cases use simulated establishment and local sockets. The [run record](https://github.com/QRCS-CORP/SATP/actions/runs/52447587266) contains both jobs.

## Residual provenance

The [main run](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615) retains a failed GitHub conclusion. The following dispositions preserve the original records.

- Both V2-FAULT jobs completed all ten checks. Reporting stopped because the expected line count omitted the new condition in each receive loop. The corrected calculation uses the original LLVM exports and counts all three added lines. No executable was run again.
- The original AVX-512 hosts lacked required CPU features. The [RCS](https://github.com/QRCS-CORP/SATP/actions/runs/52162507727) and [AES-GCM](https://github.com/QRCS-CORP/SATP/actions/runs/52162502497) allocations each ran their workload once on a compatible CPU.
- The first macOS ARM64 RCS allocation ended before runner assignment. Only that unstarted job received a retry. Carried-forward records with unchanged timestamps and runner identity add no observations.

## Reconcile coverage from retained data

For the original RX-TERM result, run the [reporting script](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/Residual/coverage.py) in a checkout of [391c333](https://github.com/QRCS-CORP/SATP/commit/391c333385f197dfcf42281d9df176c64f796324). Its recovery input comprises the four original archives for RUNTIME-RCS, RUNTIME-AES-GCM, PA04-RUNTIME-RCS and PA04-RUNTIME-AES-GCM, each named by numeric artifact ID with a `.zip` extension. The catalogue retains the pre-RX-TERM file counts required for reconstruction.

The recovery operation reconstructs the masks in the register. Compare each V2-FAULT archive’s original `coverage.json` with the matching mask and the register’s observed results. All six production files must match. The line numerator credits only measured additions to the conservative prior count. The branch calculation adds only newly observed outcomes.

For the TR-01/02 update, use the [coverage reconciliation script](https://github.com/QRCS-CORP/SATP/blob/7bf82ce41c7ba6e70f73c3d47475462e8912f866/Assurance/Residual/transport_coverage.py) from a checkout of the [prior publication](https://github.com/QRCS-CORP/SATP/commit/7bf82ce41c7ba6e70f73c3d47475462e8912f866). Place the original V2-FAULT archives in `archives/17995639514.zip` and `archives/17997001070.zip`. Verify the ZIP digests in the [catalogue](../index.json). Extract the two new exports from artifact `18111771847` into `RCS/` and from `18110869753` into `AES-GCM/`.

```sh
python3 -B Assurance/Residual/transport_coverage.py RCS RCS/coverage.json RCS/coverage.lcov archives
python3 -B Assurance/Residual/transport_coverage.py AES-GCM AES-GCM/coverage.json AES-GCM/coverage.lcov archives
```

The script checks the source identities, old masks, additional RX-TERM outcomes and every projected branch coordinate. It removes the two superseded client predicates, clears prior credit for the server resize failure and requires a new hit. For each file it checks the LCOV LF and LH values against LLVM JSON and uses line entries to verify the changed statements. LLVM lists macro definitions separately in LCOV. These entries contribute no extra line credit. The full LLVM denominator applies.

The conservative line calculation carries forward all 116 prior misses per profile. The old client helper contributed 17 executable lines and the new helper contributes three. The server adds five counted lines. Both profiles executed all eight replacement and added lines. The [register](../campaign.json) records the calculation under `transport_review.coverage`.

For the final TR-03 calculation, use the [cleanup reconciliation script](../Residual/cleanup_coverage.py) from the final repository root. Keep the original V2-FAULT and TR-01/02 archives as specified above, and extract the new coverage exports from artifact `18114750744` into `RCS/` and `18113489101` into `AES-GCM/`.

```sh
python3 -B Assurance/Residual/cleanup_coverage.py RCS RCS/coverage.json RCS/coverage.lcov archives
python3 -B Assurance/Residual/cleanup_coverage.py AES-GCM AES-GCM/coverage.json AES-GCM/coverage.lcov archives
```

The script verifies current source blobs, prior archive hashes, executable line identities, matching branch coordinates and all three changed statements. It merges the new branch outcomes with the prior masks conservatively. The register stores the results under `cleanup_review.coverage`. This reconciliation reads existing exports and requires no new execution.
