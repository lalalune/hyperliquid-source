"""Write the raw log behind every number in README.md: build, replay, test, a codegen-unit sweep and a one-crate control.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-firewall-retain/offline.py DIR  (DIR: scratch build directory)
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = Path(sys.argv[1]).resolve()
NOISE = re.compile(r"^\s*(Compiling|warning|-->|\||=|\d+ \||help|Finished|\.\.\.)")


def run(*args, cwd=ROOT, env=None):
    print("$", *[str(a).replace(str(DIR), "DIR") for a in args])
    out = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    for line in (out.stdout+out.stderr).splitlines():
        if line.strip() and not NOISE.match(line):
            print(line.replace(str(ROOT)+"/", "").replace(str(DIR), "DIR"))
    print("exit", out.returncode)
    print()


def build(copy):
    env = {**os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-p", "firewall-retain-probe"], cwd=copy,
                   env=env, check=True, capture_output=True)
    found = []
    for obj in sorted((copy/"t/release/deps").glob("firewall_retain_probe-*.o")):
        for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True).stdout.splitlines():
            f = line.split()
            if len(f) == 4 and "5btree3map" in f[3] and "14ExtractIfInner" in f[3] and "5btree6remove" not in f[3]:
                found.append(int(f[1], 16))
        dis = subprocess.run(["objdump", "-dr", obj], capture_output=True, text=True).stdout
        found += ["GOT call" for _ in re.findall(r"R_X86_64_GOTPCREL\S*\s+\S*2Fw6lookup", dis)]
        found += ["direct call" for _ in re.findall(r"R_X86_64_PLT32\s+\S*2Fw6lookup", dis)]
    return found or ["inlined"]


rel = str(HERE.relative_to(ROOT))
run("rustc", "+1.95.0", "-V")
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_firewall_retain")

print("== codegen-unit sweep: ExtractIfInner::next length and how it calls Fw::lookup (node: 410 bytes at 0x51eab50, GOT call)")
for units in (1, 2, 4, 6, 8, 16):
    copy = DIR/f"cgu{units}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
    (copy/"Cargo.toml").write_text((copy/"Cargo.toml").read_text(encoding="utf-8").replace("codegen-units = 6", f"codegen-units = {units}"), encoding="utf-8")
    print("codegen-units", units, *build(copy))
    shutil.rmtree(copy)

print("== control: Fw::lookup defined in the probe crate itself (one crate)")
copy = DIR/"one-crate"
shutil.rmtree(copy, ignore_errors=True)
shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
main = (copy/"bin/src/main.rs").read_text(encoding="utf-8").replace("use firewall_up::Fw;", "mod up;\nuse up::Fw;")
(copy/"bin/src/main.rs").write_text(main, encoding="utf-8")
shutil.copy(copy/"up/src/lib.rs", copy/"bin/src/up.rs")
print("one crate", *build(copy))
shutil.rmtree(copy)
