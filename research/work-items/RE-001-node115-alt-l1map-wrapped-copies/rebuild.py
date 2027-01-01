#!/usr/bin/env python3
"""Rebuild the copies of nested L1Map rows and compare them with node 115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile every probe of units.json into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions
  --register    write the registry shard and the evidence digests
  --control DIR compile the bare-map probe and another unit count and print how many recorded windows they equal

The comparison is the one of RE-001-node115-alt-l1map-rows with the copy labels of RE-001-node115-alt-l1map-ops.
Only the build, the object scan and the names differ.
"""
from bisect import bisect_left
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", HERE.parent/"RE-001-node115-alt-l1map-ops/rebuild.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)
rows = ops.rows
insert, run, compare = rows.insert, rows.run, rows.compare
UNITS = json.loads((HERE/"units.json").read_bytes())
SHARD = "research/byte-windows/rust-alloc-l1map-wrapped-copies.json"
NAMES = ("bulk_steal_right", "bulk_push", "clone_subtree", "drop_in_place", "insert_entry", "clone_try_fold", "map_fold",
         "try_fold", "fold", "remove", "clone", "drop")


def portable(symbol):
    return re.sub(r"\.llvm\.\d+", "", re.sub(r"Cs[0-9A-Za-z]+_(?=\d+copies_)", "", symbol))


def compile_probe(directory):
    """One crate and one codegen-unit count per directory; dependencies always use the default of 16."""
    for name, counts in UNITS.items():
        for count in counts:
            env = {**os.environ, "CARGO_TARGET_DIR": str(Path(directory)/f"{name}-{count}"),
                   "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
            subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--bin", name, "--",
                            f"-Ccodegen-units={count}"], cwd=HERE, env=env, check=True)


def functions(directory):
    """Every compiled function with one body per build, as (code, relocations, exception table, constants).

    The key is "probe@units symbol", because one function can have another body at another unit count.
    """
    found, repeated = {}, set()
    for name, counts in UNITS.items():
        for count in counts:
            objects = []
            for path in sorted((Path(directory)/f"{name}-{count}/release/deps").glob(name+"-*.o")):
                if path.read_bytes()[:4] != bytes([127])+b"ELF":
                    continue
                obj = rows.insert.Object(path)
                obj.others = objects
                objects.append(obj)
                for symbol, kind, section, value, size in obj.symbols:
                    if kind != 2 or not section or size < rows.MINIMUM:
                        continue
                    code = obj.content(section)[value:value+size]
                    links = [(a-value, k, x, n) for a, k, x, n in obj.relocations(section) if value <= a < value+size]
                    table = next((i for i, n in enumerate(obj.names) if n == ".gcc_except_table."+symbol), None)
                    key = f"{name}@{count} {portable(symbol)}"
                    if found.get(key, (code,))[0] != code:
                        repeated.add(key)
                    found.setdefault(key, (code, links, obj.content(table) if table else b"", obj))
    return {k: v for k, v in found.items() if k not in repeated}


def kind(symbol):
    """Name the function family from the mangled name; an iterator method is not named after its closure argument."""
    method = re.search(r"8Iterator(?:8(try_fold)|4(fold))", symbol)
    if method and re.match(r"\S+ _RINvX", symbol):
        return method[1] or method[2]
    for name in NAMES:
        if re.search(rf"(?<!\d){len(name)}{name}", symbol):
            return name
    return "other"


def discover(target, built):
    """Equal functions for every FDE that no other packet registers (the search of the rows packet with a sorted lookup)."""
    sys.path.insert(0, str(rows.ROOT/"tools"))
    from byte_progress import load_registry
    owned = sorted((w["start"], w["end"]) for w in load_registry(rows.ROOT)["windows"] if w["target"] == "node115"
                   and HERE.name not in w["evidence"])
    reach, last = [], 0
    for _, end in owned:
        last = max(last, end)
        reach.append(last)
    by_size = {}
    for start, row in target.fdes.items():
        at = bisect_left(owned, (row["end"], 0))
        if not at or reach[at-1] <= start:
            by_size.setdefault(row["end"]-start, []).append((start, target.body(start)))
    found, rejected = {}, []
    for name in sorted(built):
        code, links = built[name][:2]
        masked = {i for r in links for i in range(r[0], r[0]+4)}
        if len(code)-len(masked) < len(code)//2:
            continue
        for start, body in by_size.get(len(code), []):
            if start in found or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
                continue
            try:
                compare(target, start, *ops.describe(built[name]))
            except (KeyError, ValueError) as error:
                rejected.append((hex(start), len(code), kind(name), str(error)[:160]))
                continue
            found[start] = name
    return found, sorted({r for r in rejected if int(r[0], 16) not in found})


rows.HERE, rows.portable, rows.compile_probe, rows.functions, rows.kind = HERE, portable, compile_probe, functions, kind
rows.discover = discover
ops.portable = portable


def owner(symbol):
    """The crate that defines the function: the first crate path in the mangled name."""
    return re.search(r"_(4core|5alloc)", symbol)[1][1:]


def register():
    sys.path.insert(0, str(rows.ROOT/"tools"))
    from byte_progress import load_registry
    report = json.loads((HERE/"records.json").read_bytes())
    code = (HERE/"bodies.bin").read_bytes()
    taken = [(w["start"], w["end"]) for w in load_registry(rows.ROOT)["windows"] if w["target"] == "node115"
             and HERE.name not in w["evidence"]]
    base = str(HERE.relative_to(rows.ROOT))
    evidence, windows, already = base+"/records.json", [], 0
    for i, record in enumerate(report["records"]):
        if any(a < record["end"] and record["start"] < b for a, b in taken):
            already += 1
            continue
        function = report["functions"][record["function"]]
        crate, at, size = owner(function["symbol"]), function["source_offset"], function["length"]
        windows.append(dict(
            id=f"node115-l1map-wrapped-copies-{record["start"]:x}",
            label=f"{crate} (rustc 1.95.0 sysroot) {function["kind"]} for a row layout "
                  f"[stand-in types; caller not identified] ({record["start"]:#x})",
            component="foundation", dependency="rust-"+crate, target="node115", start=record["start"], end=record["end"],
            target_body_sha256=record["target_body_sha256"],
            source=dict(path=base+"/bodies.bin", encoding="binary", offset=at, length=size,
                        body_sha256=sha256(code[at:at+size]).hexdigest()),
            source_kind="sysroot-crate rebuild",
            boundary_basis="Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function of the probe outside its relocation "
                           "fields; exception tables and referenced constants are equal and every operand resolves consistently",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    (rows.ROOT/SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows), separators=(",", ":"), sort_keys=True)+"\n")
    path = rows.ROOT/"research/byte-windows.json"
    registry = json.loads(path.read_bytes())
    if SHARD not in registry["shards"]:
        registry["shards"].append(SHARD)
    for name in ("records.json", "bodies.bin"):
        registry["evidence_sha256"][f"{base}/{name}"] = sha256((HERE/name).read_bytes()).hexdigest()
    path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(json.dumps(dict(registered=len(windows), bytes=sum(w["end"]-w["start"] for w in windows), already_registered=already), sort_keys=True))


def control(directory):
    """Negative controls: the same rows without the wrapper, and with the wrapper at 16 codegen units."""
    target = insert.Target()
    report = json.loads((HERE/"records.json").read_bytes())
    starts = [r["start"] for r in report["records"]
              if report["functions"][r["function"]]["symbol"].startswith("copies_bytes20@")]
    for name, counts in (("copies_bytes20", [2, 5]), ("copies_bytes20", [16]), ("copies_control_bare", [2, 5, 16])):
        UNITS.clear()
        UNITS[name] = counts
        compile_probe(directory)
        equal, lengths = set(), {}
        for symbol, entry in functions(directory).items():
            if kind(symbol) in ("clone", "clone_subtree") and "5BytesKj14_" in symbol:
                lengths.setdefault(kind(symbol), set()).add(len(entry[0]))
            for start in starts:
                if target.fdes[start]["end"]-start == len(entry[0]):
                    try:
                        compare(target, start, *ops.describe(entry))
                    except (KeyError, ValueError):
                        continue
                    equal.add(start)
        print(name, "units", counts, "equal windows", len(equal), "of", len(starts),
              {k: sorted(v) for k, v in sorted(lengths.items())})


if __name__ == "__main__":
    if "--register" in sys.argv:
        register()
    elif "--control" in sys.argv:
        control(Path(sys.argv[sys.argv.index("--control")+1]).resolve())
    else:
        rows.main()
