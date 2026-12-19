#!/usr/bin/env python3
"""Build the fees.rs panic Location harness and run RE-002 data comparison on it (issue 3913).

Two builds from harness/ (so rustc records the path l1/src/fees/fees.rs): exact (the index w[1] at line 259,
column 57, as the node Location 0x6468b98 says) and shifted (control: one more space, column 58).
Writes results.json. Needs rustc 1.95.0 (rustup toolchain 1.95.0). The captured node is only read.
"""
import json
import pickle
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
WORK = ROOT / "work" / "RE-004-node115-fees-locations"
RE002 = ROOT / "research/work-items/RE-002-node115-data-objects"
SRC = "l1/src/fees/fees.rs"
FLAGS = ["--edition=2021", "--crate-name", "fees_pl", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
         "-C", "save-temps"]
OBJECT = 0x6468b98
FUNCTION = 0x36e1b10


def run(tag):
    tree = WORK / tag / "tree"
    objs = WORK / tag / "objects"
    for d in (tree, objs):
        shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(HERE / "harness", tree)
    objs.mkdir(parents=True)
    if tag == "shifted":
        p = tree / SRC
        lines = p.read_text().split("\n")
        lines[258] = lines[258].replace("|w|", "|w| ", 1)
        p.write_text("\n".join(lines))
    (tree / "build").mkdir()
    subprocess.run(["rustc", "+1.95.0", *FLAGS, SRC, "-o", "build/fp"], cwd=tree, check=True)
    for f in (tree / "build").glob("*.rcgu.o"):
        shutil.copy(f, objs / f.name)
    name = "fees-locations-" + tag
    out = subprocess.run([sys.executable, "-B", "compare.py", name, str(objs)], cwd=RE002, check=True,
                         capture_output=True, text=True).stdout.strip().splitlines()[-1]
    print(out)
    d = pickle.loads((ROOT / "work/RE-002-node115-data-objects/compare" / f"{name}.pickle").read_bytes())
    ranges = {va: (size, row[0]) for (va, size), row in d["ranges"].items()}
    size, verdict = ranges.get(OBJECT, (None, "not reached by a paired function"))
    fn = d["functions"].get(FUNCTION)
    column = (tree / SRC).read_text().split("\n")[258].index("w[1]") + 1
    return {"summary": json.loads(out), "column": column,
            "objects": {hex(OBJECT): {"size": size, "verdict": verdict}},
            "functions": {hex(FUNCTION): ({"verdict": fn[0], "raw_equal_bytes": fn[3], "compiled_symbol": fn[4]} if fn
                                          else {"verdict": "not paired"})}}


def main():
    res = {tag: run(tag) for tag in ("exact", "shifted")}
    (HERE / "results.json").write_text(json.dumps(res, indent=1, sort_keys=True) + chr(10))
    for tag, r in res.items():
        print(tag, "column", r["column"], hex(OBJECT), r["objects"][hex(OBJECT)]["verdict"], hex(FUNCTION),
              r["functions"][hex(FUNCTION)]["verdict"])


if __name__ == "__main__":
    main()
