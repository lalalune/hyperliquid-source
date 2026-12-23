"""Write the raw log behind every number in README.md: build, compare, replay, test and negative layouts.

Usage: python3 -B research/work-items/RE-002-node115-foundation-btree-clones/offline.py DIR  (DIR: scratch build directory)
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = Path(sys.argv[1]).resolve()
NOISE = re.compile(r"^\s*(Compiling|Finished|warning|-->|\||=|\d+ \||help|Ran )")


def run(*args):
    print("$", *[str(a).replace(str(DIR), "DIR") for a in args])
    out = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    for line in (out.stdout+out.stderr).splitlines():
        if line.strip() and not NOISE.match(line):
            print(line.replace(str(ROOT)+"/", "").replace(str(DIR), "DIR"))
    print("exit", out.returncode)
    print()


rel = str(HERE.relative_to(ROOT))
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py", "--compare-builds", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_foundation_btree_clones")

spec = importlib.util.spec_from_file_location("packet", HERE/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
target = packet.insert.Target()
# Each control changes one thing in the source and builds with 256 codegen units.
CONTROLS = [
    ("signed words instead of a float", "bin/btree_clones", "Pair<[u32; 3], f64>", "Pair<[u32; 3], i64>", 0x5239230, "PairAmj3_"),
    ("fixed field order", "bin/btree_clones", "Pair<[u32; 3], u64>", "Two<u64, [u32; 3]>", 0x24668a0, "TwoyAmj3_"),
    ("array of 20 bytes and a flag instead of 21 bytes", "bin/btree_clones", "Pair<Bytes<21>,", "Pair<(Bytes<20>, bool),", 0x5232960, "PairT"),
    ("byte integer instead of the one-byte enum", "lib", "choice: Choice,", "choice: u8,", 0x523a880, "6Record"),
    ("enum copied last", "lib", "    choice: Choice,\n    word: u64,\n    bytes: Bytes<20>,\n", "    word: u64,\n    bytes: Bytes<20>,\n    choice: Choice,\n", 0x523a880, "6Record"),
    ("one map in the key", "bin/btree_clones", "Two<L1Map<u64, u64>, L1Map<Bytes<20>, u64>> => ();", "Two<L1Map<u64, u64>, [u64; 4]> => ();", 0x521f930, "5L1Map"),
    ("words copied as two arrays", "bin/btree_clones", "Two<u64, [u64; 9]>", "Two<u64, Two<[u64; 2], [u64; 7]>>", 0x245d980, "Twoy"),
    ("inline copy of the vector item", "lib", "#[inline(never)]\n    fn clone", "#[inline]\n    fn clone", 0x5239be0, "9OutOfLineKj2_"),
]
print("== controls: one change each, body length and first difference outside relocation fields")
for number, (label, path_name, old, new, start, mark) in enumerate(CONTROLS):
    copy = ROOT/"work"/f"btree-clones-control-{number}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "*.md", "*.py", "*.sha256", "__pycache__"))
    path = copy/f"src/{path_name}.rs"
    text = path.read_text()
    assert old in text, label
    path.write_text(text.replace(old, new))
    path = copy/"src/lib.rs"
    path.write_text(path.read_text().replace("../../RE-001-node115-alt-l1map-rows", str(HERE.parent/"RE-001-node115-alt-l1map-rows")))
    path = copy/"Cargo.toml"
    path.write_text(path.read_text().replace("../../../src/", str(ROOT/"src")+"/"))
    env = {**os.environ, "CARGO_TARGET_DIR": str(DIR/"control/units256"), "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "256",
           "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    shutil.rmtree(DIR/"control/units256/release/deps", ignore_errors=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True, capture_output=True)
    body = target.body(start)
    print(f"{start:#x} {len(body)} {label}")
    for name, entry in sorted(packet.values.scan(DIR/"control/units256").items()):
        if packet.kind(name) != "clone_subtree" or mark not in name:
            continue
        code, rows = entry[:2]
        masked = {i for r in rows for i in range(r[0], r[0]+4)}
        first = next((i for i, (a, b) in enumerate(zip(code, body)) if a != b and i not in masked), None)
        equal = len(code) == len(body) and first is None
        print("   ", len(code), "EQUAL" if equal else f"differs, first at +{first:#x}" if first is not None else "differs in length")
    shutil.rmtree(copy)
