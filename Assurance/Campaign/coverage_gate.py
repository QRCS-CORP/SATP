"""Evaluate native protocol coverage only (LLVM JSON coverage summary)."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    summary = json.load(stream)["data"][0]["totals"]

failed = False
for measure, threshold in (("lines", 95.0), ("branches", 90.0)):
    actual = summary[measure]
    percent = actual["percent"]
    print(f"{measure}: {actual['covered']}/{actual['count']} ({percent:.2f}%); target {threshold:.0f}%")
    if actual["count"] == 0 or percent < threshold:
        failed = True

sys.exit(int(failed))
