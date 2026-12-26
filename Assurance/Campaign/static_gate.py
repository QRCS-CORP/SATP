"""Retain and classify every scan-build HTML report by actual source ownership."""
import argparse
import html
import json
from pathlib import Path
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument("report_directory", type=Path)
parser.add_argument("repository", type=Path)
parser.add_argument("scan_log", type=Path)
parser.add_argument("result_file", type=Path)
args = parser.parse_args()
root = args.repository.resolve()
reports = []
for path in sorted(args.report_directory.rglob("report-*.html")):
    contents = path.read_text(encoding="utf-8", errors="replace")
    metadata = {}
    for name in ("FILE", "LINE", "TYPE", "DESC"):
        match = re.search(r"<!-- BUG" + name + r" (.*?) -->", contents)
        metadata[name.lower()] = html.unescape(match.group(1)) if match else None
    source = Path(metadata["file"] or "")
    if not source.is_absolute():
        source = root / source
    source = source.resolve()
    if not all(metadata.values()):
        scope = "unclassified"
    elif source.is_relative_to(root / "Source" / "SATP"):
        scope = "satp"
    elif source.is_relative_to(root / "qsc-src" / "Source" / "QSC"):
        scope = "qsc_dependency"
    else:
        scope = "unclassified"
    reports.append({"report": str(path), "scope": scope, **metadata})

log = args.scan_log.read_text(encoding="utf-8", errors="replace")
counts = re.findall(r"scan-build: (\d+) bugs? found\.", log)
zero = "scan-build: No bugs found." in log
expected = int(counts[-1]) if counts else (0 if zero else None)
counts_by_scope = {scope: sum(r["scope"] == scope for r in reports)
                   for scope in ("satp", "qsc_dependency", "unclassified")}
result = {"reported_total": expected, "retained_total": len(reports),
          "counts": counts_by_scope, "reports": reports}
args.result_file.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print("Clang analyzer scope:", json.dumps(counts_by_scope))
if expected is None or expected != len(reports):
    print("ERROR: scan-build report count could not be reconciled.", file=sys.stderr)
    sys.exit(1)
if counts_by_scope["qsc_dependency"]:
    print("Dependency diagnostics retained separately; SATP scope acceptance does not accept QSC findings.")
if counts_by_scope["satp"] or counts_by_scope["unclassified"]:
    print("SATP or unclassified diagnostics require review.", file=sys.stderr)
    sys.exit(1)
