# Public SATP assurance runners

`run_linux.sh` runs the public core qualification and writes logs beneath `build/assurance/`. The companion `run_windows.ps1` provides a local Windows runner. The [integrated qualification](../QPA-SATP-04.md) verifies Windows/MSVC and Linux/GCC through the hosted CMake workflow and Windows native Visual Studio solution.

Supply the pinned QSC source separately with matching architecture and cipher settings. Record the exact SATP and QSC revisions with the test output.
