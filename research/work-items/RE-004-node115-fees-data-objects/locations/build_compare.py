#!/usr/bin/env python3
"""Build the fees.rs panic Location harness and run RE-002 data comparison on it (issue 3913).

Two builds from harness/ (so rustc records the path l1/src/fees/fees.rs): exact (the index w[1] at line 259,
column 57, as the node Location 0x6468b98 says) and shifted (control: one more space, column 58).
Two builds of the open-order cap source: cap (split_cap.py moves its add calls to the files and positions of the
node Locations 0x6483fe0, 0x6492e68 and 0x6493948) and cap-original (control: src/node115-fees/src/open_order_cap.rs
as it is, with the RE-004-node115-open-order-cap flags).
Three cargo builds of RE-004-node115-user-slice-volume: slice (split_slice.py), slice-merged (control: the accumulate
addition shares the add_notional Location) and slice-original (control: the packet source as it is). All three remap
src to l1/src and the indexmap registry directory to the vendored path that the node Location 0x6493b30 names.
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
CAP_OBJECTS = [0x6483fe0, 0x6492e68, 0x6493948, 0x648c4c0, 0x6476b48]
CAP_FUNCTIONS = [0x2a82220, 0x5495210, 0x5495680, 0x2b91990]
CAP_FLAGS = ["--crate-type=lib", "--edition=2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=on"]


def compare(name, objs):
    out = subprocess.run([sys.executable, "-B", "compare.py", name, str(objs)], cwd=RE002, check=True,
                         capture_output=True, text=True).stdout.strip().splitlines()[-1]
    print(out)
    return json.loads(out), pickle.loads((ROOT / "work/RE-002-node115-data-objects/compare" / f"{name}.pickle").read_bytes())


SLICE_OBJECTS = [0x6483fe0, 0x6492e68, 0x6493948, 0x64aa3c8, 0x6493b30]
SLICE_FUNCTIONS = [0x543dc50, 0x543e100]
VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"


def run_slice(tag):
    sys.path.insert(0, str(HERE))
    import split_slice
    package = WORK / tag / "package"
    objs = WORK / tag / "objects"
    target = WORK / tag / "target"
    for d in (package, objs, target):
        shutil.rmtree(d, ignore_errors=True)
    objs.mkdir(parents=True)
    split_slice.split(package, {"slice": "split", "slice-merged": "merged", "slice-original": "original"}[tag])
    meta = json.loads(subprocess.run(["cargo", "+1.95.0", "metadata", "--format-version", "1", "--offline", "--locked"],
                                     cwd=package, check=True, capture_output=True, text=True).stdout)
    indexmap = next(p["manifest_path"] for p in meta["packages"] if p["name"] == "indexmap").rsplit("/", 1)[0]
    flags = f"--remap-path-prefix=src=l1/src --remap-path-prefix={indexmap}={VENDOR}"
    env = {**__import__("os").environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": flags}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--lib"], cwd=package, env=env,
                   check=True, capture_output=True)
    subprocess.run(["ar", "x", str(target / "release/libuser_slice_volume.rlib")], cwd=objs, check=True)
    summary, d = compare("fees-locations-" + tag, objs)
    ranges = {va: (size, row[0]) for (va, size), row in d["ranges"].items()}
    objects = {hex(a): dict(zip(("size", "verdict"), ranges.get(a, (None, "not reached by a paired function"))))
               for a in SLICE_OBJECTS}
    functions = {}
    for a in SLICE_FUNCTIONS:
        fn = d["functions"].get(a)
        functions[hex(a)] = ({"verdict": fn[0], "differing_data": [list(x) for x in fn[5]]} if fn
                             else {"verdict": "not paired"})
    return {"summary": summary, "objects": objects, "functions": functions}


def run_cap(tag):
    tree = WORK / tag / "tree"
    objs = WORK / tag / "objects"
    for d in (tree, objs):
        shutil.rmtree(d, ignore_errors=True)
    objs.mkdir(parents=True)
    if tag == "cap":
        sys.path.insert(0, str(HERE))
        import split_cap
        split_cap.split(tree)
        subprocess.run(["rustc", "+1.95.0", *CAP_FLAGS, "l1/src/open_order_cap.rs", "-o", str(objs / "v.o")], cwd=tree,
                       check=True)
    else:
        subprocess.run(["rustc", "+1.95.0", *CAP_FLAGS, "src/node115-fees/src/open_order_cap.rs", "-o",
                        str(objs / "v.o")], cwd=ROOT, check=True)
    summary, d = compare("fees-locations-" + tag, objs)
    ranges = {va: (size, row[0]) for (va, size), row in d["ranges"].items()}
    objects = {hex(a): dict(zip(("size", "verdict"), ranges.get(a, (None, "not reached by a paired function"))))
               for a in CAP_OBJECTS}
    functions = {}
    for a in CAP_FUNCTIONS:
        fn = d["functions"].get(a)
        functions[hex(a)] = ({"verdict": fn[0], "differing_data": [list(x) for x in fn[5]]} if fn
                             else {"verdict": "not paired"})
    return {"summary": summary, "objects": objects, "functions": functions}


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
    for f in sorted((tree / "build").glob("*.rcgu.o")):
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
    res.update({tag: run_cap(tag) for tag in ("cap", "cap-original")})
    res.update({tag: run_slice(tag) for tag in ("slice", "slice-merged", "slice-original")})
    (HERE / "results.json").write_text(json.dumps(res, indent=1, sort_keys=True) + chr(10))
    for tag in ("cap", "cap-original", "slice", "slice-merged", "slice-original"):
        print(tag, {k: v["verdict"] for k, v in res[tag]["objects"].items()},
              {k: v["verdict"] for k, v in res[tag]["functions"].items()})
    for tag in ("exact", "shifted"):
        r = res[tag]
        print(tag, "column", r["column"], hex(OBJECT), r["objects"][hex(OBJECT)]["verdict"], hex(FUNCTION),
              r["functions"][hex(FUNCTION)]["verdict"])


if __name__ == "__main__":
    main()
