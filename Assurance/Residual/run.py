"""Execute exactly one frozen job. All paths and arguments come from the checked-in register."""
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path("Assurance/Residual")
OUT = Path("evidence")
OUT.mkdir(exist_ok=True)
REGISTER = json.loads(Path("Assurance/campaign.json").read_text())
JOB = next(j for j in REGISTER["jobs"] if j["job_id"] == sys.argv[1])
ENV = os.environ.copy()


def check(valid, message):
    if not valid:
        raise RuntimeError(message)


def run(args, name, seconds=180, capture=False):
    with (OUT / "commands.jsonl").open("a") as f:
        f.write(json.dumps([str(x) for x in args]) + "\n")
    with (OUT / name).open("wb") as log:
        result = subprocess.run(args, stdout=log, stderr=subprocess.PIPE if capture else subprocess.STDOUT,
                                timeout=seconds, env=ENV)
    if result.stderr:
        (OUT / (name + ".stderr")).write_bytes(result.stderr)
    data = (OUT / name).read_text(errors="replace")
    if not capture or result.returncode:
        print(data[-2500:], flush=True)
    result.check_returncode()
    return data


def verify():
    git = lambda *args: subprocess.check_output(["git", *args], text=True).strip()
    versions = {"host": platform.platform(), "machine": platform.machine(), "python": sys.version,
                "job": JOB["job_id"], "revision": git("rev-parse", "HEAD"), "image": ENV.get("ImageVersion"),
                "source": git("rev-parse", "HEAD:Source"), "run_id": ENV.get("GITHUB_RUN_ID"),
                "attempt": ENV.get("GITHUB_RUN_ATTEMPT"), "job_id": ENV.get("GITHUB_JOB")}
    (OUT / "environment.json").write_text(json.dumps(versions, indent=2))
    check(versions["source"] == REGISTER["baseline"]["source_tree"], "source drift")
    for name, digest in REGISTER["inputs_sha256"].items():
        raw = subprocess.check_output(["git", "show", "HEAD:" + name])
        check(hashlib.sha256(raw).hexdigest() == digest, "changed input: " + name)
        check(Path(name).read_bytes().replace(b"\r\n", b"\n") == raw.replace(b"\r\n", b"\n"), "working copy drift: " + name)
    if JOB["cipher"]:
        qsc = git("-C", "qsc-src", "rev-parse", "HEAD")
        check(qsc == REGISTER["baseline"]["qsc_revision"], "QSC drift")
        (OUT / "qsc-revision.txt").write_text(qsc + "\n")
    (OUT / "job.json").write_text(json.dumps(JOB, indent=2))


def control():
    src = str(ROOT / "controls.c")
    run(["clang-18", "--version"], "compiler.txt")
    if JOB["job_id"] == "H03":
        run(["clang-18", "-g", "-O1", "-pthread", "-fsanitize=thread", src, "-o", "sync"], "build.log")
        ENV["TSAN_OPTIONS"] = "halt_on_error=1"
        log = run(["./sync"], "sync.log", 30)
        check(log.strip() == "PASS synchronized counter", "synchronized control")
    else:
        run(["clang-18", "-O0", "-pthread", "-fprofile-instr-generate", "-fcoverage-mapping", src, "-o", "line"], "build.log")
        ENV["LLVM_PROFILE_FILE"] = "evidence/line.profraw"
        run(["./line"], "line.log", 30)
        run(["llvm-profdata-18", "merge", "-sparse", "evidence/line.profraw", "-o", "evidence/line.profdata"], "merge.log")
        listing = run(["llvm-cov-18", "show", "./line", "-instr-profile=evidence/line.profdata",
                       "-show-branches=count", "-use-color=false"], "line-report.txt")
        for marker, count in (("MUST_BE_COVERED", "1"), ("MUST_BE_UNCOVERED", "0")):
            rows = [line for line in listing.splitlines() if marker in line]
            check(len(rows) == 1 and rows[0].split("|")[1].strip() == count, marker)
        check(re.search(r"True:\s*0,\s*False:\s*1", listing), "untaken branch missing")


def sarif():
    matches = []
    for path in (OUT / "sarif").rglob("*.sarif"):
        for analysis in json.loads(path.read_text())["runs"]:
            for alert in analysis["results"]:
                if alert.get("ruleId") != "cpp/unsigned-comparison-zero":
                    continue
                for location in alert["locations"]:
                    physical = location["physicalLocation"]
                    if physical["artifactLocation"].get("uri", "").endswith("controls.c"):
                        line = physical["region"]["startLine"]
                        check("value >= 0U" in (ROOT / "controls.c").read_text().splitlines()[line-1], "unexpected location")
                        matches.append([analysis["tool"]["driver"].get("semanticVersion"), line])
    check(matches, "missing required control diagnostic")
    (OUT / "control.json").write_text(json.dumps(matches))


def native():
    profile = JOB["cipher"]
    isa = JOB["isa"]
    kind = JOB["mode"]
    system = platform.system()
    compiler = JOB["compiler"]
    if system == "Linux":
        run(["lscpu"], "cpu.txt")
        if isa != "SCALAR":
            flags = set(next(l for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("flags")).split())
            need = {"avx2", "aes", "pclmulqdq", "bmi2"}
            if isa == "AVX512-VAES":
                need.update({"avx512f", "avx512bw", "avx512dq", "avx512vl", "vaes"})
            check(not need - flags, "host lacks ISA: " + str(need - flags))
    run(["cmake", "--version"], "cmake.txt")
    if system != "Darwin":
        check(platform.machine().lower() in ("amd64", "x86_64"), "expected x64 host")
    if compiler == "cl":
        check(ENV.get("VSCMD_ARG_TGT_ARCH") == "x64", "MSVC x64 environment")
    if compiler != "cl":
        run([compiler, "--version"], "compiler.txt")
    target = "ResidualFailure" if kind == "failure" else "ResidualPeer"
    config = ["cmake", "-S", str(ROOT), "-B", "build", "-G", "Ninja",
              "-DSATP_ROOT=" + (Path.cwd() / "Source/SATP").as_posix(),
              "-DQSC_ROOT=" + (Path.cwd() / "qsc-src/Source/QSC").as_posix(), "-DSATP_CIPHER=" + profile,
              "-DSATP_ISA=" + isa, "-DCMAKE_C_COMPILER=" + compiler, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
              "-DCMAKE_BUILD_TYPE=" + ("Debug" if kind in ("failure", "thread") else "Release")]
    if system == "Darwin":
        config.append("-DCMAKE_OSX_ARCHITECTURES=" + JOB["architecture"])
    if kind == "failure":
        config.append("-DCMAKE_C_FLAGS=-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping")
        ENV.update(ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1",
                   LLVM_PROFILE_FILE=str(OUT.resolve() / "native.profraw"))
    if kind == "thread":
        config.append("-DCMAKE_C_FLAGS=-O1 -g -fsanitize=thread -fno-omit-frame-pointer")
        ENV["TSAN_OPTIONS"] = "halt_on_error=1"
    run(config, "configure.log")
    run(["cmake", "--build", "build", "--target", target, "--verbose", "--parallel", "2"], "build.log", 720)
    exe = Path("build") / (target + (".exe" if system == "Windows" else ""))
    if system == "Darwin":
        run(["lipo", str(exe), "-verify_arch", JOB["architecture"]], "arch.log")
    commands = Path("build/compile_commands.json").read_bytes()
    (OUT / "compile_commands.json").write_bytes(commands)
    (OUT / "binary.sha256").write_text(hashlib.sha256(exe.read_bytes()).hexdigest())
    log = run([str(exe)], "result.log", 90)
    check("[FAIL]" not in log, "fixture failure")
    actual = re.findall(r"^\[PASS\] SATP-RES-(\w+) ", log, re.M)
    check(actual == JOB["test_ids"], "wrong discovery: " + str(actual))
    if kind == "failure":
        run(["llvm-profdata-18", "merge", "-sparse", "evidence/native.profraw", "-o", "evidence/native.profdata"], "merge.log")
        run(["llvm-cov-18", "export", str(exe), "-instr-profile=evidence/native.profdata",
             "-ignore-filename-regex=/(qsc-src|Assurance|Test)/"], "coverage.json", capture=True)
        run([sys.executable, str(ROOT / "coverage.py"), profile, "evidence/coverage.json"], "cumulative.json", capture=True)


if __name__ == "__main__":
    verify()
    if len(sys.argv) > 2 and sys.argv[2] == "verify":
        sys.exit(0)
    if JOB["mode"] == "formal":
        run(["bash", str(ROOT / "formal.sh")], "formal.log", 1740)
    elif JOB["mode"] == "codeql":
        sarif()
    elif JOB["mode"] == "control":
        control()
    else:
        native()
