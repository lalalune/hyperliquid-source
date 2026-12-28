# SPDX-License-Identifier: MIT
"""Compile the existing address-set harness. Localize the shared insertion sort."""
from pathlib import Path
import re
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent / "RE-002-node115-address-set-collects"
SORT = "insertion_sort_shift_left"
FEATURES = "c0,c1,c2,c3,c4,c5,c6,c7,c8"


def specialize(deps, work, symbol, insertion):
    # Locate the two final ThinLTO units by definition, independent of the
    # temporary names and codegen unit numbering chosen by rustc.
    units = {}
    for path in deps.glob("*address_set_collects.*after-pm.bc"):
        text = subprocess.check_output(["llvm-dis", path, "-o", "-"], text=True)
        for name in (symbol, insertion):
            if re.search(r'^define [^\n]*@"?' + re.escape(name) + r'"?\(', text, re.M):
                if name in units:
                    raise ValueError("duplicate definition")
                units[name] = path
    if units[symbol] == units[insertion]:
        raise ValueError("expected separate units")
    run = lambda args: subprocess.run(args, cwd=work, check=True)
    run(["llvm-extract", "--func=" + insertion, units[insertion], "-o", "sort.bc"])
    ir = subprocess.check_output(["llvm-link", units[symbol], "sort.bc", "-S", "-o", "-"],
                                 cwd=work, text=True)
    calls = [s for s in ir.splitlines() if "call void @" + insertion in s]
    if len(calls) != 13 or not all(", i64 noundef 1, ptr " in s for s in calls):
        raise ValueError("insertion offset")
    old = "define hidden void @" + insertion + "("
    if ir.count(old) != 1:
        raise ValueError("sort linkage")
    local = ir.replace(old, "define internal void @" + insertion + "(")
    subprocess.run(["opt", "-passes=ipsccp,deadargelim", "-o", "special.bc"],
                   cwd=work, input=local.encode(), check=True)
    result = subprocess.check_output(["llvm-dis", "special.bc", "-o", "-"], cwd=work, text=True)
    definition, = [s for s in result.splitlines() if s.startswith("define internal void @" + insertion)]
    if "%1) unnamed_addr" not in definition:
        raise ValueError("sort specialization")
    run(["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
         "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic",
         "-filetype=obj", "special.bc", "-o", "special.o"])
    return work / "special.o"


def build(work):
    # The four-unit configuration provides an independent two-argument
    # insertion sort. The eight-unit one keeps the full borrowed-set loop.
    probe = runpy.run_path(str(HARNESS / "verify.py"))
    config = probe["DOC"]["builds"]["main"]
    small = probe["rebuild"]("main", work)
    (sort_name, sort), = [(name, f) for name, fs in small.items() if SORT in name
                          for f in fs if len(f["body"]) == 209]
    config["cargo"] = ["--bin", "address_sets", "--features", FEATURES, "--config",
                       "profile.release.package.address-set-collects.codegen-units=8"]
    built = probe["rebuild"]("main", work)
    (name, plain), = [(name, f) for name, fs in built.items() if "BTreeSet" in name
                      and "9from_iter" in name for f in fs if len(f["body"]) == 1004]
    insertion, = [r["symbol"] for r in plain["rel"] if SORT in r["symbol"]]
    deps = work / HARNESS.name / "main/release/deps"
    path = specialize(deps, work, name, insertion)
    funcs = dict(probe["Obj"](path).funcs())
    final = funcs[name]
    # These anonymous constants live in another unit of the same Rust build.
    locations = {r["symbol"]: r["object"] for r in plain["rel"] if r["kind"] == 2}
    for row in final["rel"]:
        if row["kind"] == 2:
            row["object"] = locations[row["symbol"]]
    return dict(plain=(name, plain), collector=(name, final), local_sort=(insertion, funcs[insertion]),
                separate_sort=(sort_name, sort))
