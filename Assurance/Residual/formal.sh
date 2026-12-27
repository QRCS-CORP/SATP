#!/usr/bin/env bash
set -euo pipefail
root=Assurance/Residual
mkdir -p tool/{maude,tamarin} evidence
curl -fsSL --retry 3 https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip -o tool/maude.zip
curl -fsSL --retry 3 https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz -o tool/tamarin.tar.gz
echo '72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c  tool/maude.zip
201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6  tool/tamarin.tar.gz' | sha256sum -c | tee evidence/packages.txt
unzip -qo tool/maude.zip -d tool/maude
tar -xzf tool/tamarin.tar.gz -C tool/tamarin
solver=$(find "$PWD/tool/maude" -type f -name maude -print -quit)
exe=$(find "$PWD/tool/tamarin" -type f -name tamarin-prover -print -quit)
test -n "$solver" && test -n "$exe"
chmod +x "$solver" "$exe"
export MAUDE_LIB="$(dirname "$solver")"
export PATH="$MAUDE_LIB:$PATH"
maude --version | tee evidence/solver.txt
grep -Fx '3.5.1' evidence/solver.txt
"$exe" --version > evidence/version.txt 2>&1
grep -F '1.12.0' evidence/version.txt
if grep -Ei 'unsupported version|installation: failed' evidence/version.txt; then exit 1; fi
prove() {
  cp "$root/$1.spthy" evidence/
  timeout "$2" "$exe" --prove "evidence/$1.spthy" >"evidence/$1.log" 2>&1 || { tail -80 "evidence/$1.log"; exit 1; }
  tail -25 "evidence/$1.log"
  if grep -Ei 'unsupported version|WARNING:|analysis incomplete|wellformedness checks failed' "evidence/$1.log"; then exit 1; fi
}
prove control 120
prove negative 120
grep -E '^[[:space:]]*reachable .*verified' evidence/control.log
grep -E '^[[:space:]]*secrecy .*verified' evidence/control.log
grep -E '^[[:space:]]*secrecy .*falsified' evidence/negative.log
prove residual 1200
while read -r lemma; do
  grep -E "^[[:space:]]*$lemma .*verified" evidence/residual.log
done < <(awk '/^lemma / {sub(/:/,"",$2);print $2}' "$root/residual.spthy")
test "$(grep -c '^lemma ' "$root/residual.spthy")" -eq 8
