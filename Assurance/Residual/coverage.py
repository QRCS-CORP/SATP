"""Reproduce the PA-05 branch union and apply only new matching outcomes."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import json
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def locations(export):
    result = {}
    for f in export["data"][0]["files"]:
        if "/Source/SATP/" not in f["filename"] or not f["branches"]:
            continue
        name = Path(f["filename"]).name
        require(name not in result, "duplicate file " + name)
        outcomes = {}
        for row in f["branches"]:
            require(len(row) == 9, "unexpected LLVM format")
            key = tuple(row[:4] + row[6:])
            require(key not in outcomes, "ambiguous branch")
            outcomes[key] = [int(n > 0) for n in row[4:6]]
        require(2 * len(outcomes) == f["summary"]["branches"]["count"], "raw denominator")
        result[name] = outcomes
    return result


def fingerprint(outcomes):
    return sha256(json.dumps(sorted(outcomes), separators=(",", ":")).encode()).hexdigest()


def project(name, union):
    """Map the three RX-TERM edits without awarding new outcomes."""
    if name == "satp.c":
        def shift(n):
            return n + int(n >= 345)
        return {(shift(a), b, shift(c), d, *rest): bits
                for (a, b, c, d, *rest), bits in union.items()}
    if name in ("client.c", "server.c"):
        n, start = (248, 13) if name == "client.c" else (301, 15)
        lines = Path("Source/SATP", name).read_text(encoding="utf-8-sig").splitlines()
        left = "satp_decrypt_error_message(&err, pprcv->pcns, rbuf) == true"
        right = "err == satp_error_cipher_auth_failure"
        require(lines[n-2][start-1:] == left + " ||", "RX-TERM left operand")
        offset = lines[n-1].index(right) + 1
        end = start + len(left)
        union[n-1, start, n-1, end, 0, 0, 4] = union.pop((n, start, n, end, 0, 0, 4))
        union[n, offset, n, offset + len(right), 0, 0, 4] = [0, 0]
    return union


def index_archives(profile, archive_dir):
    catalogue = json.loads(Path("Assurance/index.json").read_text())
    jobs = {j["id"]: j for j in catalogue["jobs"]}
    def read(job_id):
        job = jobs[job_id]
        artifact = job["artifact"]
        path = Path(archive_dir) / (str(artifact["id"]) + ".zip")
        require(sha256(path.read_bytes()).hexdigest() == artifact["sha256"], "digest")
        with ZipFile(path) as z:
            require(z.testzip() is None, "CRC")
            env = z.read("environment.txt").decode().splitlines()
            require(env[:2] == [job["source_commit"], catalogue["qsc_pin"]], "source")
            require(any("clang version 18." in line for line in env), "compiler")
            return locations(json.loads(z.read("coverage.json")))
    old = read("RUNTIME-" + profile)
    current = read("PA04-RUNTIME-" + profile)
    result = {}
    files = catalogue["coverage_reconciliation"]["profiles"][profile]["files"]
    for f in files:
        name = f["file"]
        counts = f["reconciled"]["branches"]
        if not counts["count"]:
            continue
        now = current[name]
        before = old[name] if f["unchanged"] else now
        require(now.keys() == before.keys(), "baseline mismatch " + name)
        bits = "".join(str(max(a, b)) for k in sorted(now) for a, b in zip(now[k], before[k]))
        require((len(bits), bits.count("1")) == (counts["count"], counts["covered"]), name)
        union = project(name, {k: [max(a, b) for a, b in zip(now[k], before[k])] for k in now})
        bits = "".join(str(bit) for k in sorted(union) for bit in union[k])
        result[name] = {"coordinates_sha256": fingerprint(union), "hit_mask": bits}
    require(set(result) == set(current), "file mismatch")
    return result


def reconcile(profile, fresh):
    campaign = json.loads(Path("Assurance/campaign.json").read_text())
    baseline = campaign["coverage"][profile]
    export = json.loads(Path(fresh).read_text())
    new = locations(export)
    require(new.keys() == baseline["files"].keys(), "unexpected scope")
    lines_reported = sum(f["summary"]["lines"]["count"] for f in export["data"][0]["files"]
                         if "/Source/SATP/" in f["filename"] and Path(f["filename"]).name in new)
    require(lines_reported == baseline["lines"][1], "line denominator drift")
    added = []
    covered = total = 0
    for name, entry in baseline["files"].items():
        mask = entry["hit_mask"]
        total += len(mask)
        covered += mask.count("1")
        hit = new[name]
        require(fingerprint(hit) == entry["coordinates_sha256"], "coordinate drift " + name)
        require(2 * len(hit) == len(mask), "outcome count")
        for i, key in enumerate(sorted(hit)):
            for side, n in enumerate(hit[key]):
                if n and mask[2*i+side] == "0":
                    added.append([name, *key, ("true", "false")[side]])
    require([covered, total] == baseline["branches"], "inconsistent baseline")
    lines, line_total = baseline["lines"]
    # Only the added operand lines and the new status assignment can earn extra line credit.
    extra_lines = []
    for f in export["data"][0]["files"]:
        name = Path(f["filename"]).name
        line = {"client.c": 248, "server.c": 301, "satp.c": 345}.get(name)
        if line is None or "/Source/SATP/" not in f["filename"]:
            continue
        # If there is no segment on the line, the preceding counted region must span it.
        segments = f["segments"]
        if name == "satp.c":
            prev = [r for r in segments if r[0] <= line][-1]
            require(prev[:2] == [344, 3] and prev[3:] == [True, True, False], "assignment scope")
            hit = prev[2] > 0
        else:
            hit = any(r[0] == line and r[2] > 0 and r[3:] == [True, True, False] for r in segments)
        if hit:
            extra_lines.append([name, line])
    lines += len(extra_lines)
    passed = (covered + len(added))*100 >= 90*total and lines*100 >= 95*line_total
    print(json.dumps({"profile": profile, "additional_lines": extra_lines, "line_lower_bound": [lines, line_total],
                      "original_branches": [covered, total], "additional_outcomes": added,
                      "cumulative_branches": [covered+len(added), total], "pass": passed}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    if sys.argv[1] == "recover":
        print(json.dumps({p: index_archives(p, sys.argv[2]) for p in ("RCS", "AES-GCM")}, indent=2))
    else:
        sys.exit(reconcile(sys.argv[1], sys.argv[2]))
