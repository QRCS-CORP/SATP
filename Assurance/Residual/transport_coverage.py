"""Audit cumulative Linux scalar coverage for the SATP transport changes.

From the tested public checkout with the publication commit in local history:
python3 Assurance/Residual/transport_coverage.py RCS coverage.json coverage.lcov archives
Use AES-GCM for the alternate build. Supply the same LLVM 18 capture in both
formats and the original V2-FAULT archive as archives/<artifact-id>.zip.
"""

__license__ = """/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile

BASE = "391c333385f197dfcf42281d9df176c64f796324"
ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "Source" / "SATP"
REVISED = {
    "client.c": "44cf8df110f87b65d46cf97dcd131adb9dcca08d",
    "client.h": "effe05bd4d7e7a71c10daa158708419e040d53af",
    "server.c": "7ed8c9627433cbde8d603aab825d1802c4d33dc5",
}
REMOVED = {(372, 6, 372, 18, 0, 0, 4), (374, 7, 374, 44, 0, 0, 4)}
RESIZE = (220, 12, 220, 24, 0, 0, 4)


def require(condition, reason):
    """Reject incompatible or incomplete observations before computing a verdict."""
    if not condition:
        raise ValueError(reason)


def original(path):
    """Read an immutable SATP publication input from local Git history."""
    return subprocess.check_output(["git", "show", BASE + ":" + path], cwd=ROOT)


def check_sources(inventory):
    """Pin the reviewed source edits so the coordinate translation is unambiguous."""
    blobs = {}
    for path, entry in inventory.items():
        name = Path(path).name
        raw = (CORE / name).read_bytes().replace(b"\r\n", b"\n")
        blob = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
        require(blob == REVISED.get(name, entry["blob"]), "unexpected source: " + name)
        blobs[name] = blob
    return blobs


def native_name(path):
    """Limit collection to the six native translation units."""
    path = path.replace("\\", "/")
    if "/Source/SATP/" in "/" + path and path.endswith(".c"):
        return Path(path).name
    return None


def read_export(data):
    """Return native LLVM file records and unique predicate outcomes."""
    files = {}
    require(len(data["data"]) == 1, "expected a single LLVM export")
    for f in data["data"][0]["files"]:
        name = native_name(f["filename"])
        if not name:
            continue
        require(name not in files, "duplicate file: " + name)
        hits = {}
        for row in f["branches"]:
            key = tuple(row[:4] + row[6:])
            require(len(row) == 9 and key not in hits and row[0] == row[2], "unexpected predicate")
            hits[key] = [int(n > 0) for n in row[4:6]]
        summary = f["summary"]["branches"]
        require(2 * len(hits) == summary["count"] and
                sum(map(sum, hits.values())) == summary["covered"], "branch totals: " + name)
        files[name] = (f["summary"]["lines"], hits)
    return files


def read_lcov(path, fresh):
    """Check per-line LCOV identities and counts against the companion JSON export."""
    result = {}
    name = None
    totals = {}
    for row in path.read_text(encoding="utf-8").splitlines():
        if row.startswith("SF:"):
            name = native_name(row[3:])
            if name:
                require(name not in result, "duplicate LCOV file: " + name)
                result[name] = {}
                totals[name] = {}
                source = (CORE / name).read_text(encoding="utf-8-sig").splitlines()
        elif row == "end_of_record":
            name = None
        elif name and row.startswith(("LH:", "LF:")):
            totals[name][row[:2]] = int(row[3:])
        elif name and row.startswith("DA:"):
            number, hits = map(int, row[3:].split(",")[:2])
            require(number > 0 and hits >= 0 and number not in result[name], "invalid DA entry")
            # LLVM emits DA rows for expanded #define locations outside functions.
            # LF/LH and the JSON function totals count the executable locations.
            require(number <= len(source), "line outside source")
            if not source[number - 1].lstrip().startswith("#define "):
                result[name][number] = hits
    require(result.keys() == fresh.keys(), "LCOV scope differs from JSON")
    for name, lines in result.items():
        summary = fresh[name][0]
        require(totals[name] == {"LF": summary["count"], "LH": summary["covered"]},
                "LCOV summary disagrees with JSON: " + name)
        require(len(lines) == summary["count"] and sum(n > 0 for n in lines.values()) ==
                summary["covered"], "LCOV line totals disagree with JSON: " + name)
    return result


def recover(profile, directory, index, baseline):
    """Verify the retained archive and recover the published branch union by side."""
    job_id = "V2-FAULT-RCS" if profile == "RCS" else "V2-FAULT-AES"
    job = next(j for j in index["jobs"] if j["id"] == job_id)
    artifact = job["artifact"]
    path = directory / (str(artifact["id"]) + ".zip")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == artifact["sha256"], "archive digest")
    with ZipFile(path) as archive:
        require(archive.testzip() is None, "archive CRC")
        env = json.loads(archive.read("environment.json"))
        require(env["job"] == job_id and env["revision"] == job["source_commit"] and
                env["source"] == index["source_tree"] and
                archive.read("qsc-revision.txt").decode().strip() == index["qsc_pin"], "archive identity")
        files = read_export(json.loads(archive.read("coverage.json")))
    require(files.keys() == baseline["files"].keys() and len(files) == 6, "historical scope")
    extra = []
    for name, (_, predicates) in files.items():
        metadata = baseline["files"][name]
        keys = sorted(predicates)
        fingerprint = hashlib.sha256(json.dumps(keys, separators=(",", ":")).encode()).hexdigest()
        mask = metadata["hit_mask"]
        require(fingerprint == metadata["coordinates_sha256"] and len(mask) == 2 * len(keys),
                "historical coordinate mismatch: " + name)
        for i, key in enumerate(keys):
            for side, label in enumerate(("true", "false")):
                if mask[2 * i + side] == "1":
                    predicates[key][side] = 1
                elif predicates[key][side]:
                    extra.append([name, *key, label])
    require(sorted(extra) == sorted(baseline["observed"]["additional_outcomes"]), "historical union")
    return artifact["id"], files


def project(name, old):
    """Retire both legacy checks and reset the changed server allocation outcome."""
    result = {}
    if name == "client.c":
        require(REMOVED <= old.keys(), "legacy predicate mismatch")
    for key, bits in old.items():
        line, col, end, limit, *kind = key
        if name == "client.c" and key in REMOVED:
            continue
        if name == "server.c" and key == RESIZE:
            bits = [bits[0], 0]
        offset = 0
        if name == "client.c" and line > 387:
            offset = -20
        if name == "server.c" and line > 320:
            offset = 6
        mapped = (line + offset, col, end + offset, limit, *kind)
        require(mapped not in result, "duplicate projection")
        result[mapped] = bits
    return result


def reconcile(args):
    """Retain all historical line misses and credit the revised code only from fresh DA hits."""
    index = json.loads(original("Assurance/index.json"))
    campaign = json.loads(original("Assurance/campaign.json"))
    blobs = check_sources(campaign["source_review"]["inventory"])
    baseline = campaign["coverage"][args.profile]
    artifact, old = recover(args.profile, args.archives, index, baseline)
    fresh = read_export(json.loads(args.export.read_bytes()))
    require(old.keys() == fresh.keys(), "unexpected production file set")
    lines = read_lcov(args.lcov, fresh)
    # Include braces and the else line when LLVM counts them, never comment lines.
    revised = {"client.c": set(range(365, 368)), "server.c": set(range(321, 327))}
    mandatory = {"client.c": {366}, "server.c": {324, 325}}
    prior_hits = prior_total = carried = total = 0
    additions = []
    by_file = {}
    for name in sorted(old):
        prior_lines, historical = old[name]
        current_lines, measured = fresh[name]
        prior_hits += sum(map(sum, historical.values()))
        prior_total += 2 * len(historical)
        mapped = project(name, historical)
        require(mapped.keys() == measured.keys(), "branch coordinate drift: " + name)
        inherited = sum(map(sum, mapped.values()))
        carried += inherited
        total += 2 * len(mapped)
        added = 0
        for key in sorted(mapped):
            for side, label in enumerate(("true", "false")):
                if measured[key][side] and not mapped[key][side]:
                    additions.append([name, *key, label])
                    added += 1
        changed = {n: lines[name][n] for n in sorted(revised.get(name, set()) & lines[name].keys())}
        require(mandatory.get(name, set()) <= changed.keys(), "missing changed line: " + name)
        # Old client helper lines 369..387 contained two non-counted blank lines.
        retired = 17 if name == "client.c" else 0
        require(current_lines["count"] - len(changed) == prior_lines["count"] - retired,
                "unexplained line displacement: " + name)
        by_file[name] = {"lines": current_lines["count"], "changed_DA": changed,
                         "branches": [inherited + added, 2 * len(mapped)]}

    observed = baseline["observed"]
    require([prior_hits, prior_total] == observed["cumulative_branches"], "published branches")
    prior_lines, prior_count = observed["line_lower_bound"]
    require(prior_count == sum(f[0]["count"] for f in old.values()) and
            prior_count - prior_lines == 116, "published lines")
    line_total = sum(f[0]["count"] for f in fresh.values())
    missed = [[name, n] for name, f in by_file.items() for n, hits in f["changed_DA"].items() if not hits]
    lower = line_total - 116 - len(missed)
    branch_hits = carried + len(additions)
    server_false = bool(fresh["server.c"][1][RESIZE][1])
    return {
        "profile": args.profile, "baseline": BASE, "archive_id": artifact, "source_blobs": blobs,
        "files": by_file, "prior_lines": [prior_lines, prior_count], "prior_misses_retained": 116,
        "changed_line_misses": missed, "line_lower_bound": [lower, line_total],
        "prior_branches": [prior_hits, prior_total], "removed_client_predicates": sorted(REMOVED),
        "server_reset_predicate": RESIZE, "server_false_hit": server_false,
        "carried_branch_hits": carried, "fresh_additions": additions, "cumulative_branches": [branch_hits, total],
        "pass": server_false and not missed and 100 * lower >= 95 * line_total and 100 * branch_hits >= 90 * total,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("RCS", "AES-GCM"))
    parser.add_argument("export", type=Path)
    parser.add_argument("lcov", type=Path)
    parser.add_argument("archives", type=Path)
    result = reconcile(parser.parse_args())
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["pass"] else 1)
