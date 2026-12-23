"""Write the raw log behind every number in README.md: build, replay, test, and the codegen-unit sweep.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-rayon-extend/offline.py DIR  (DIR: scratch build directory)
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


rel = str(HERE.relative_to(ROOT))
run("rustc", "+1.95.0", "-V")
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_rayon_extend")

print("== codegen-unit sweep: lengths of the three collect_with_consumer bodies (node 432, 418, 452 bytes at 0x4301b30, 0x4301ce0, 0x4301e90)")
for units in (1, 4, 8, 10, 16, 20):
    copy = DIR/f"cgu{units}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
    toml = (copy/"Cargo.toml").read_text().replace("codegen-units = 10", f"codegen-units = {units}")
    (copy/"Cargo.toml").write_text(toml)
    env = {**os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True,
                   capture_output=True)
    sizes = {}
    out = subprocess.run(["nm", "-S", "--defined-only", copy/"t/release/rayon_extend"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line.split()
        if len(f) == 4 and "21collect_with_consumer" in f[3]:
            elem = next(t for t in ("4H112", "4E112", "3E40") if t in f[3])
            sizes[elem] = int(f[1], 16)
    found = [f"{k[1:]}={sizes[k]}" for k in ("3E40", "4E112", "4H112") if k in sizes]
    print("codegen-units", units, *found or ["all inlined"])
    shutil.rmtree(copy)
