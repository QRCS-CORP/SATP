#!/usr/bin/env bash
set -euo pipefail
mkdir -p tool evidence/sarif
curl -fsSL --retry 3 https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-cpp-linux64.tar.zst -o tool/cpp.tar.zst
echo '2488602f8d85350466e1ba7744d58ebde46ea23703ff8945fff2ac59d826a10e  tool/cpp.tar.zst' | sha256sum -c | tee evidence/package.txt
tar --zstd -xf tool/cpp.tar.zst -C tool
exe=$(find "$PWD/tool" -type f -name codeql -print -quit)
test -x "$exe"
"$exe" version | tee evidence/codeql-version.txt
grep -F '2.27.7' evidence/codeql-version.txt
"$exe" database create db --language=cpp --command='gcc -DRES_CODEQL -c Assurance/Residual/controls.c -o synthetic.o' 2>&1 | tee evidence/extract.log
"$exe" database analyze db codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls --format=sarif-latest --output=evidence/sarif/controls.sarif --threads=2 2>&1 | tee evidence/analyze.log
