# Public SATP assurance runners

`run_linux.sh` is exercised by the release maintainer and writes local evidence logs beneath `build/assurance/`. `run_windows.ps1` is a proposed Windows runner and **has not yet been executed**; Windows/MSVC acceptance is open.

The QSC source must be supplied separately, with the architecture/profile matching the entire build. The wrapper does not fetch dependencies or alter them. Do not compare a different Git/QSC branch without documenting its identity.
