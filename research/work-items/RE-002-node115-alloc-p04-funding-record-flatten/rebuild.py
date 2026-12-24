#!/usr/bin/env python3
"""Rebuild the funding-distribution record flattening (Vec<Record>::from_iter over FlatMap<IntoIter<Settlement>, Vec<Record>>)
and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the rebuild module of RE-001-node115-alt-l1map-rows (same object reader, relocation masking,
operand resolution and exception-table check). This packet only changes the build and restricts the compiled
functions to the instances over the probe's Settlement and Record types.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("l1map_rows_rebuild", HERE.parent/"RE-001-node115-alt-l1map-rows/rebuild.py")
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
rows.HERE = HERE
CRATE = "funding_record_flatten_probe"


def portable(symbol):
    """v0 symbol without the probe crate disambiguator and LLVM suffix, which depend on the checkout path."""
    return re.sub(r"\.llvm\.\d+", "", re.sub(r"Cs[0-9A-Za-z]+_(?=28funding_record_flatten_probe)", "", symbol))


def compile_probe(directory):
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": "-Csymbol-mangling-version=v0",
           "CARGO_INCREMENTAL": "0"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                    "--target", "x86_64-unknown-linux-gnu", "--", "-Csave-temps"], cwd=HERE, env=env, check=True)


def functions(directory):
    """Compiled functions over Settlement or Record with one body, as (code, relocations, exception table, object)."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory)/"x86_64-unknown-linux-gnu/release/deps").glob(CRATE+"-*.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind_, section, value, size in obj.symbols:
            if kind_ != 2 or not section or size < rows.MINIMUM or kind(name) == "other":
                continue
            code = obj.content(section)[value:value+size]
            relocs = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
            table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table."+name), None)
            entry = (code, relocs, obj.content(table) if table else b"", obj)
            if portable(name) in found:
                repeated.add(portable(name))
            found[portable(name)] = entry
    return {k: v for k, v in found.items() if k not in repeated}


def kind(symbol):
    if "10Settlement" not in symbol and "6Record" not in symbol:
        return "other"
    if "7FlatMap" in symbol and "4next" in symbol and "drop_in_place" not in symbol:
        return "flatmap_next"
    if "21spec_from_iter_nested" in symbol and "9from_iter" in symbol:
        return "from_iter"
    if "13drop_in_place" in symbol:
        return "drop_in_place"
    return "other"


rows.portable, rows.compile_probe, rows.functions, rows.kind = portable, compile_probe, functions, kind

if __name__ == "__main__":
    rows.main()
