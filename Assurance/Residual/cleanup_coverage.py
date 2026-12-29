"""Reconcile the public SATP TR-03 Linux scalar LLVM 18 coverage evidence.

Run with Git history, the TR-03 exports and the original V2-FAULT and TR ZIPs.
python3 -B Assurance/Residual/cleanup_coverage.py RCS coverage.json coverage.lcov archives
Use AES-GCM for the other profile. Name each ZIP by its numeric artifact ID.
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
import zipfile

import transport_coverage as transport
from transport_coverage import require

BASE = "7bf82ce41c7ba6e70f73c3d47475462e8912f866"
CLIENT = "31cb4346f1bfc41fe640e559ec4555d71ce60c3c"
CHANGED = (100, 487, 651)


def published(path):
    """Read the public baseline for the two earlier transport fixes."""
    data = subprocess.check_output(["git", "show", BASE + ":" + path], cwd=transport.ROOT)
    return json.loads(data)


def check_sources(inventory):
    """Accept the reviewed client revision and the other fifteen original blobs."""
    blobs = {}
    for path, entry in inventory.items():
        name = Path(path).name
        raw = (transport.CORE / name).read_bytes().replace(b"\r\n", b"\n")
        blob = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
        expected = CLIENT if name == "client.c" else entry["blob"]
        require(blob == expected, "unexpected source: " + name)
        blobs[name] = blob
    return blobs


def combine(name, old, fresh):
    """Merge true and false hits separately at identical LLVM branch coordinates."""
    require(old.keys() == fresh.keys(), "branch coordinate drift: " + name)
    added = []
    for key in sorted(old):
        for side, label in enumerate(("true", "false")):
            if fresh[key][side] and not old[key][side]:
                old[key][side] = 1
                added.append([name, *key, label])
    return added


def recover(profile, directory, campaign):
    """Rebuild the published branch hits and executable line map from original exports."""
    index = published("Assurance/index.json")
    record = campaign["transport_review"]["coverage"][profile]
    prior, files = transport.recover(profile, directory,
                                     json.loads(transport.original("Assurance/index.json")),
                                     campaign["coverage"][profile])
    job = next(j for j in index["jobs"] if j["id"] == "TR-" + profile)
    artifact = job["artifact"]
    path = directory / (str(artifact["id"]) + ".zip")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == artifact["sha256"], "TR digest")
    with zipfile.ZipFile(path) as archive:
        require(archive.testzip() is None, "TR CRC")
        measured = transport.read_export(json.loads(archive.read("coverage.json")))
        lines = transport.read_lcov(zipfile.Path(archive, "coverage.lcov"), measured)
    require(measured.keys() == files.keys() == record["files"].keys(), "TR scope")
    hits = {}
    additions = []
    for name in sorted(files):
        predicates = transport.project(name, files[name][1])
        additions.extend(combine(name, predicates, measured[name][1]))
        summary = record["files"][name]
        require(summary["lines"] == len(lines[name]), "TR executable lines: " + name)
        require(summary["branches"] == [sum(map(sum, predicates.values())), 2 * len(predicates)],
                "TR branch totals: " + name)
        hits[name] = predicates
    require(additions == record["fresh_additions"] and prior == record["archive_id"], "TR union")
    return [prior, artifact["id"]], hits, lines


def reconcile(args):
    """Retain the published line misses and require fresh hits at all changed statements."""
    campaign = published("Assurance/campaign.json")
    blobs = check_sources(campaign["source_review"]["inventory"])
    archived, old, old_lines = recover(args.profile, args.archives, campaign)
    record = campaign["transport_review"]["coverage"][args.profile]
    measured = transport.read_export(json.loads(args.export.read_bytes()))
    require(measured.keys() == old.keys(), "native scope")
    lines = transport.read_lcov(args.lcov, measured)
    prior_hits, branch_count = record["cumulative_branches"]
    require(sum(sum(map(sum, f.values())) for f in old.values()) == prior_hits and
            2 * sum(map(len, old.values())) == branch_count, "published branch count")
    lower, count = record["line_lower_bound"]
    require(sum(map(len, old_lines.values())) == count and count - lower == 116, "published lines")
    files = {}
    additions = []
    missed = []
    for name in sorted(old):
        require(lines[name].keys() == old_lines[name].keys(), "line coordinate drift: " + name)
        changed = {}
        if name == "client.c":
            for number in CHANGED:
                require(number in lines[name], "missing cleanup line")
                changed[number] = lines[name][number]
                if not changed[number]:
                    missed.append([name, number])
        hits = old[name]
        additions.extend(combine(name, hits, measured[name][1]))
        files[name] = {"lines": len(lines[name]), "changed_DA": changed,
                       "branches": [sum(map(sum, hits.values())), 2 * len(hits)]}
    lower -= len(missed)
    covered = prior_hits + len(additions)
    return {
        "profile": args.profile, "baseline": BASE, "archive_ids": archived, "source_blobs": blobs,
        "files": files, "prior_lines": record["line_lower_bound"], "prior_misses_retained": 116,
        "changed_line_misses": missed, "line_lower_bound": [lower, count],
        "prior_branches": record["cumulative_branches"], "fresh_additions": additions,
        "cumulative_branches": [covered, branch_count],
        "pass": not missed and 100 * lower >= 95 * count and 100 * covered >= 90 * branch_count,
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
