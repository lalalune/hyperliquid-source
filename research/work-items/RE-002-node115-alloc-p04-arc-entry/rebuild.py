#!/usr/bin/env python3
"""Rebuild the BTreeMap<[u8; 32], Arc<T>> VacantEntry::insert_entry of an L1Map and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The comparison is the rebuild module of RE-001-node115-alt-l1map-rows (same object reader, relocation masking,
operand resolution and exception-table check). This packet only changes the build: a two-crate workspace, because
node #115 calls Arc::drop_slow through the GOT, which rustc emits when an upstream crate already instantiates it.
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
CRATE = "arc_entry_probe"


def portable(symbol):
    return re.sub(r"\.llvm\.\d+", "", re.sub(r"Cs[0-9A-Za-z]+_(?=(15arc_entry_probe|12arc_entry_up))", "", symbol))


def compile_probe(directory):
    env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": "-Csymbol-mangling-version=v0"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--target", "x86_64-unknown-linux-gnu",
                    "-p", "arc-entry-probe", "--", "-Csave-temps"], cwd=HERE, env=env, check=True)


def functions(directory):
    """Every compiled function of the probe crate with one body, as (code, relocations, exception table, object)."""
    found, repeated, objects = {}, set(), []
    for path in sorted((Path(directory)/"x86_64-unknown-linux-gnu/release/deps").glob(CRATE+"-*.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        obj = rows.insert.Object(path)
        obj.others = objects
        objects.append(obj)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < rows.MINIMUM:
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
    for name in ("insert_entry", "insert_recursing", "drop_slow", "remove", "pop_first", "pop_last", "from_iter", "next"):
        if name in symbol:
            return name
    return "other"


rows.portable, rows.compile_probe, rows.functions, rows.kind = portable, compile_probe, functions, kind

if __name__ == "__main__":
    rows.main()
