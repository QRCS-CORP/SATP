# SATP public assurance reproduction

The [evidence catalogue](../index.json) records each actual hosted job's source commit, workflow, profile, result and artifact hash. Reproduction uses the recorded immutable revision, pinned external QSC source and matching OS/compiler/ISA/cipher selection. Accepted jobs are not repeated merely for publication.

| Workflow | Evidence scope |
|---|---|
| [PA-03 native](../../.github/workflows/satp-pa-native.yml) | Historical scalar runtime, thread, static and fuzz matrix |
| [PA-03 CodeQL](../../.github/workflows/satp-pa-codeql.yml) | Historical macOS scalar functionality and CodeQL |
| [PA-03 formal](../../.github/workflows/satp-pa-formal.yml) | Historical CBMC checked framing and version-1 model |
| [PA-03 analytical](../../.github/workflows/satp-pa-analytical.yml) | Selected Dudect timing and BINSEC binary fixture |
| [PA-04 targeted](../../.github/workflows/satp-pa04-targeted.yml) | Revision-2 native exchange and selected live, memory and separate thread instrumentation |
| [PA-04 formal](../../.github/workflows/satp-pa04-formal.yml) | Revision-2 model |

Historical workflows and fixtures must be read at the specific execution commit; the older lifecycle fixture assumes the previous response size. Do not use it as a revision-2 full qualification runner without an explicit affected-path assessment. The [PA-04 native fixture](../PA04/kex_v2.c) and [revision-2 model](../PA04/satp_v2_freshness.spthy) are the targeted inputs.

The local [Linux runner](run_linux.sh) and [Windows runner](run_windows.ps1) provide the engineering baseline core qualification entry points. Supply pinned QSC separately and record actual source revisions and tool configuration. Live targets bind the fixed listener port; use disposable isolated hosts. Optional OpenSSL checks must be reported as excluded when not available, never counted as passed.

See [release gates](../RELEASE_GATES.md) for the outstanding acceptance boundary.
