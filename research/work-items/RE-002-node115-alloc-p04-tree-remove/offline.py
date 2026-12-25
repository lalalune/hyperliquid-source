"""Write the raw log behind every number in README.md: build, replay, test, and the codegen-unit sweep.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-tree-remove/offline.py DIR  (DIR: scratch build directory)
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
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_tree_remove")

print("== codegen-unit sweep: length of BTreeMap::remove per row (node: c104 630 bytes at 0x51d5130 and 0x51d5d20; c168 444 bytes at 0x51d6870; u272 398 bytes at 0x51d58b0; w64 pop_first 489 bytes at 0x51d9e00)")
for units in (1, 2, 3, 4, 5, 6, 7, 8, 16):
    copy = DIR/f"cgu{units}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
    toml = (copy/"Cargo.toml").read_text().replace("codegen-units = 6", f"codegen-units = {units}")
    (copy/"Cargo.toml").write_text(toml)
    for bin_file in sorted((copy/"src/bin").glob("*.rs")):
        bin_file.write_text(bin_file.read_text().replace("../../../", str(HERE.parent)+"/"))
    env = {**os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True,
                   capture_output=True)
    for row in ("c104", "c168", "u272", "w64"):
        sizes = set()
        for obj in sorted((copy/"t/release/deps").glob(f"l1map_operations_{row}-*.o")):
            for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True).stdout.splitlines():
                f = line.split()
                if len(f) == 4 and ("14tree_pop_first" in f[3] if row == "w64" else
                                   "8BTreeMap" in f[3] and "E6remove" in f[3] and "OccupiedEntry" not in f[3]):
                    sizes.add(int(f[1], 16))
        print("codegen-units", units, row, "tree_pop_first (BTreeMap::pop_first inlined)" if row == "w64" else "BTreeMap::remove", *sorted(sizes) or ["inlined"])
    shutil.rmtree(copy)
