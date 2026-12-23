# Public SATP assurance evidence

The files in this folder document the **public-only** regression and core assurance builds for this exact source archive. Each row denotes a registered CTest **target**, not an individual primitive test. Detailed native and core-assurance PASS/FAIL output is retained in the target logs.

Historical private SDK/ABI qualification evidence is maintained in the private SATPE assurance archive and is not duplicated here. QSC source is an external dependency, not bundled in this package.

The [integrated qualification record](../QPA-SATP-04.md) indexes current hosted CTest evidence and exact source revisions. Use `Assurance/Runners/run_linux.sh` to recreate configure, build, CTest and digest logs in an isolated workspace. Run sanitizer configurations on the target system.
