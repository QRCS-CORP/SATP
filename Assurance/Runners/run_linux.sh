#!/usr/bin/env bash
# Public SATP regression and assurance runner. Uses an external pinned QSC source.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
qsc_root="${1:-}"
if [[ -z "$qsc_root" || ! -f "$qsc_root/qsccommon.h" ]]; then
    printf 'Usage: %s /absolute/path/to/QSC-source
' "$0" >&2
    exit 2
fi
qsc_root="$(cd "$qsc_root" && pwd)"
for profile in RCS AES-GCM; do
    key="$(printf '%s' "$profile" | tr '[:upper:]-' '[:lower:]_')"
    dir="$root/build/assurance/$key"
    mkdir -p "$dir/evidence"
    cmake -S "$root" -B "$dir" -DCMAKE_BUILD_TYPE=Release -DQSC_ROOT="$qsc_root" -DSATP_CIPHER="$profile" > "$dir/evidence/configure.log" 2>&1
    cmake --build "$dir" --parallel > "$dir/evidence/build.log" 2>&1
    ctest --test-dir "$dir" --output-on-failure --no-tests=error > "$dir/evidence/ctest.log" 2>&1
    (cd "$root" && find Source/SATP Source/Test Source/Assurance -type f -print0 | sort -z | xargs -0 sha256sum) > "$dir/evidence/source-sha256.txt"
    printf '%s PASS: evidence at %s
' "$profile" "$dir/evidence"
done
