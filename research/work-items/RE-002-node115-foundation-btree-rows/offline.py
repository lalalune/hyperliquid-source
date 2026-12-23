"""Write the raw log behind every number in README.md: build, compare, replay, test and negative layouts.

Usage: python3 -B research/work-items/RE-002-node115-foundation-btree-rows/offline.py DIR  (DIR: scratch build directory)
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
run("python3", "-B", "-m", "unittest", "tests.test_node115_foundation_btree_rows")

spec = importlib.util.spec_from_file_location("packet", HERE/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
target = packet.insert.Target()
# Each control changes one thing in the source and builds with 256 codegen units.
CONTROLS = [
    ("one-byte integer key instead of the nested enums", "btree_rows_reports", "Outer => Report", "u16 => Report", 0x4cfa140, "bulk_push", "5Ownedt"),
    ("no second key for the 176-byte value", "btree_rows_large", "        i64 => Large<6>;\n", "", 0x4d0aab0, "bulk_push", "5BytesKj14_"),
    ("signed second and third key field", "btree_rows_trees", "(i32, u32, u32) =>", "(i32, i32, i32) =>", 0x3536100, "split_off", "Tll"),
    ("array value instead of a pair", "btree_rows_trees", "i32 => (u64, u64)", "i32 => [u64; 2]", 0x3536a70, "split_off", "lAyj2_"),
    ("no split caller", "btree_rows_trees", "emit!([retain split]", "emit!([retain]", 0x35b1eb0, "remove_leaf_kv", "Tlll"),
    ("byte-array key instead of four words", "btree_rows_trees", "Wide =>", "Bytes<32> =>", 0x1d57bd0, "remove_leaf_kv", "5BytesKj20_"),
    ("two more words in the value", "btree_rows_trees", "OutOfLine<9>>", "OutOfLine<11>>", 0x1d57bd0, "remove_leaf_kv", "4Wide"),
]
print("== controls: one change each, body length and first difference outside relocation fields")
for number, (label, binary, old, new, start, family, mark) in enumerate(CONTROLS):
    copy = ROOT/"work"/f"btree-rows-control-{number}"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "*.md", "*.py", "*.sha256", "__pycache__"))
    path = copy/f"src/bin/{binary}.rs"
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
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bin", binary], cwd=copy, env=env, check=True, capture_output=True)
    body = target.body(start)
    print(f"{start:#x} {len(body)} {label}")
    for name, entry in sorted(packet.values.scan(DIR/"control/units256").items()):
        if packet.kind(name) != family or mark not in name:
            continue
        code, rows = entry[:2]
        masked = {i for r in rows for i in range(r[0], r[0]+4)}
        first = next((i for i, (a, b) in enumerate(zip(code, body)) if a != b and i not in masked), None)
        equal = len(code) == len(body) and first is None
        print("   ", len(code), "EQUAL" if equal else f"differs, first at +{first:#x}" if first is not None else "differs in length")
    shutil.rmtree(copy)
