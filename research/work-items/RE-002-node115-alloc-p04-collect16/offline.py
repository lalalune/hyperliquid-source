"""Write the raw log behind every number in README.md: build, replay, test, and the codegen-unit sweep.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-collect16/offline.py DIR  (DIR: scratch build directory)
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
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_collect16")

print("== codegen-unit sweep: lengths of the six collection bodies (node: LinkedList drop 214 at 0x4592030, range from_iter 252 at 0x3d73330, IntoIter from_iter 264 at 0x3d72990, SplitN from_iter 345 at 0x3d715e0, Filter from_iter 444 at 0x3d71420, Chain from_iter 417 at 0x3d6f370)")
WANT = (("rayon_list", "LinkedList drop", ("10LinkedList", "4drop", "Drop4drop")), ("range_rows", "range from_iter", ("9from_iter", "5range5Range")),
        ("vec_rows", "IntoIter from_iter", ("9from_iter", "6option6Option")),
        ("split_n", "SplitN from_iter", ("9from_iter", "6SplitN")),
        ("filter_refs", "Filter from_iter", ("9from_iter", "4kept")),
        ("chain_opts", "Chain from_iter", ("9from_iter", "5chain5Chain")))
for units in (1, 10, 16):
    copy = DIR/f"cgu{units}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
    toml = (copy/"Cargo.toml").read_text().replace("codegen-units = 16", f"codegen-units = {units}")
    (copy/"Cargo.toml").write_text(toml)
    env = {**os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True,
                   capture_output=True)
    found = []
    for binary, label, parts in WANT:
        out = subprocess.run(["nm", "-S", "--defined-only", copy/"t/release"/binary], capture_output=True, text=True).stdout
        sizes = sorted({int(f[1], 16) for f in (line.split() for line in out.splitlines())
                        if len(f) == 4 and f[3].startswith("_R") and all(p in f[3] for p in parts)})
        found.append(f"{label}=" + ("/".join(map(str, sizes)) or "inlined"))
    print("codegen-units", units, *found)
    shutil.rmtree(copy)
