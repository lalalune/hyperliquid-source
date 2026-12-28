#!/usr/bin/env python3
"""Rebuild standard-library collection code with the codegen-unit split of node #115 and compare it with node #115.

Static only: the probe programs are compiled, never run, and the node is read as bytes.
  --build DIR   regenerate src/bin (gen.py --check must pass), compile with cargo into DIR and take the functions from there
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search every FDE that no other packet registers for equal functions
Without --build the stored bodies are compared with the node again and records.json must not change.

The comparison, operand resolution and constant checks are the unchanged code of RE-001-node115-alt-l1map-rows
(imported through RE-001-node115-alt-l1map-ops). Only the build, the object scan and the names differ.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", HERE.parent / "RE-001-node115-alt-l1map-ops/rebuild.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
JOBS = [j["name"] for j in json.loads((HERE / "jobs.json").read_text(encoding="utf-8"))]
CRATE = re.compile(r"Cs[0-9A-Za-z]+_(?=(%s)(?![0-9A-Za-z_]))" % "|".join("%d%s" % (len(j), j) for j in JOBS))
FAMILIES = ("median3_rec", "choose_pivot", "driftsort_main", "spec_from_iter", "from_iter", "bulk_push", "clone_subtree", "drop_in_place", "dying_next", "insert_recursing",
            "driftsort_main", "insertion_sort_shift_left", "clone", "drop", "next")


def portable(symbol):
    return re.sub(r"\.llvm\.\d+", "", CRATE.sub("C", symbol))


def compile_probe(directory):
    subprocess.run(["python3", "-B", str(HERE / "gen.py"), "--check"], check=True)
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--bins"], cwd=HERE, env=env, check=True)


def functions(directory):
    """Every function of every program whose copies in that program have one body, named program:symbol."""
    found, repeated = {}, set()
    for job in JOBS:
        objects = []
        for path in sorted((Path(directory) / "release/deps").glob(job + "-*.o")):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            obj = rows.insert.Object(path)
            obj.others = objects
            objects.append(obj)
            for name, kind, section, value, size in obj.symbols:
                if kind != 2 or not section or size < rows.MINIMUM:
                    continue
                code = obj.content(section)[value:value + size]
                links = [(a - value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value + size]
                table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table." + name), None)
                key = job + ":" + portable(name)
                if found.get(key, (code,))[0] != code:
                    repeated.add(key)
                found.setdefault(key, (code, links, obj.content(table) if table else b"", obj))
    return {k: v for k, v in found.items() if k not in repeated}


def kind(symbol):
    """Name the generic function family from the mangled name."""
    symbol = symbol.split(":", 1)[1]
    for name in FAMILIES:
        if re.search(r"(?<!\d)%d%s" % (len(name), name), symbol):
            return name
    raise ValueError(symbol)


rows.HERE = ops.HERE = HERE
rows.portable = ops.portable = portable
rows.compile_probe = compile_probe
rows.functions, rows.kind = functions, kind
insert, run, compare = rows.insert, rows.run, rows.compare

if __name__ == "__main__":
    rows.main()
