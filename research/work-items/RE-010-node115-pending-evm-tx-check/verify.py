#!/usr/bin/env python3
"""Compare handlers of node #115 with rebuilt Rust: text, operands, constants, unwind records.

plan.json lists the builds and, per function, every operand in order with the address that it has in the node.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("handler_unwind", HERE.parent / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
u, d = base.u, base.d
require = d.require
PLAN = json.loads((HERE / "plan.json").read_text())
DATA, PLT, GOT = 2, 4, 9
TRIPLE = "x86_64-unknown-linux-gnu"


def sources():
    return sorted({b["source"] for b in PLAN["builds"].values()})


def short(symbol):
    return re.sub(r"\.llvm\.\d+$", "", symbol)


def constant(obj, label, section, others=()):
    """What an address of the function points at: a jump table with its cases, a value with pointers, or plain bytes."""
    for other in others:
        # ThinLTO keeps a constant of another crate in the object of that crate.
        if [s for s in obj.symbols if s[0] == label and s[1] == 0] and [s for s in other.symbols if s[0] == label and s[1]]:
            obj = other
    if label not in obj.data:
        (_, index, _, _), = [s for s in obj.symbols if s[0] == label]
        label = obj.sections[index]["name"]
    if ".rela" + label not in obj.data:
        return dict(bytes=obj.data[label].hex())
    cells = list(obj.relocations(label))
    if all(k == 1 for _, k, _, _ in cells):
        return dict(pointers=len(cells))
    require(not any(obj.data[label]) and len(obj.data[label]) == 4 * len(cells), "table data")
    require(all((at, k, s) == (4 * i, 2, section) for i, (at, k, s, _) in enumerate(cells)), "table cells")
    return dict(cases=[a - at for at, _, _, a in cells])


def functions(obj, build, others=()):
    patterns = {t["pattern"] for t in PLAN["targets"] if t["build"] == build}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + r"17h[0-9a-f]{16}E", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        fields = []
        for pos, kind, label, addend in obj.relocations(section):
            field = dict(offset=pos, width=4, kind=kind, symbol=short(label), addend=addend)
            if kind == DATA:
                field["constant"] = constant(obj, label, section, others)
            fields.append(field)
        rows.append(dict(build=build, symbol=short(symbol), body=body.hex(), relocations=fields,
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def compile_sources():
    """Build the locked dependencies, then every source on its own with the stated options."""
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        packages = [x for p in PLAN["packages"] for x in ("-p", p)]
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline",
                        "--target", TRIPLE, *packages],
                       cwd=HERE / PLAN["harness"], check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps" / TRIPLE / "release/deps"
        externs = []
        for name in PLAN["externs"]:
            lib, = deps.glob(f"lib{name}-*.rlib")
            externs += ["--extern", f"{name}={lib}"]
        for build, how in sorted(PLAN["builds"].items()):
            out = tmp / build
            out.mkdir(parents=True)
            for name in sources():
                (out / name).write_bytes((HERE / name).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *PLAN["flags"], *how["flags"], "--target", TRIPLE, "-Awarnings", "-L", f"dependency={deps}",
                            "-L", f"dependency={tmp / 'deps/release/deps'}",
                            *externs, how["source"]], cwd=out, check=True)
            objects = [p.read_bytes() for p in sorted(out.glob("*.rcgu.o"))]
            objects = [d.Object(raw) for raw in objects if raw[:4] == b"\x7fELF"]
            for obj in objects:
                rows += functions(obj, build, objects)
    return rows


def place(frames, names, stubs, target, row):
    """Put the node's address into every operand of the rebuilt body."""
    start, plan, fields = target["start"], target["operands"], row["relocations"]
    body = bytes.fromhex(row["body"])
    relative = frames.image.relative()
    require(len(fields) == len(plan), f"operand count {len(fields)} for {len(plan)}")
    placed = bytearray(body)
    for field, (part, kind, where, *held) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41) if kind == GOT else (kind,)), f"operand {field['symbol']}")
        inside = field["addend"] + 4
        require(inside == 0 or kind == DATA and "bytes" in field.get("constant", {}), "addend")
        if kind == GOT:
            require((names if isinstance(held[0], str) else relative).get(where) == held[0], "GOT slot")
        elif kind == PLT:
            where = stubs[where] if isinstance(where, str) else where
            require(isinstance(plan, list) and (where in frames.at or where in stubs.values()), "callee start")
        elif "cases" in field["constant"]:
            cases = field["constant"]["cases"]
            native = struct.unpack(f"<{len(cases)}i", frames.read(where, 4 * len(cases)))
            require([where + x - start for x in native] == cases, "jump table")
        elif "pointers" in field["constant"]:
            # A panic location or vtable: file, line and column are not those of the node. Only the address is placed.
            require(held == ["panic location"] and relative.get(where), "pointer data")
        else:
            value = bytes.fromhex(field["constant"]["bytes"])
            require(0 <= inside < len(value) and frames.read(where - inside, len(value)) == value, "constant")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, where - 4 - start - pos)
    return bytes(placed)


def bind(bound, row, plan):
    """One function of one build may not stand for two addresses."""
    for field, (_, _, where, *_) in zip(row["relocations"], plan, strict=True):
        if "_ZN" in field["symbol"]:
            require(bound.setdefault((row["build"], field["symbol"]), where) == where, f"two addresses for {field['symbol']}")


def check(frames, rows, targets=None):
    names, stubs = base.imports(frames.image)
    records, bound = [], {}
    for target in targets or PLAN["targets"]:
        start = target["start"]
        native = frames.get(start)
        text = frames.read(start, native["size"])
        errors = []
        for row in rows:
            if row["build"] != target["build"] or not re.search(target["pattern"] + "17h", row["symbol"]):
                continue
            seen = dict(bound)
            try:
                require(place(frames, names, stubs, target, row) == text, "placed text")
                bind(seen, row, target["operands"])
                pad = u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]),
                                row["lsda"] and bytes.fromhex(row["lsda"]))
                bound = seen
                break
            except ValueError as error:
                errors.append(str(error))
        else:
            raise ValueError(f"{target['name']} {start:#x}: {errors}")
        body = bytes.fromhex(row["body"])
        metrics = d.compare(body, text, row["relocations"])
        require(metrics["relocation_qualified"], "comparison")
        records.append(dict(name=target["name"], start=start, end=start + len(text), build=row["build"], symbol=row["symbol"],
                            trailing_nops=pad, target_body_sha256=d.digest(text), source_body_sha256=d.digest(body),
                            relocations=[{k: v for k, v in f.items() if k != "constant"} for f in row["relocations"]],
                            comparison=metrics, body=body, placed=text))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    path, raw = HERE / "records.json", HERE / "bodies.bin"
    rows = compile_sources() if args.rebuild or args.write else json.loads(path.read_text())["objects"]
    records, blob = check(frames, rows), b""
    for r in records:
        # First the bodies as compiled, then the same with the operands placed.
        r["source_offset"], r["placed_offset"] = len(blob), len(blob) + len(r["body"])
        blob += r.pop("body") + r.pop("placed")
    keep = {r["symbol"] for r in records}
    result = dict(target_sha256=d.SHA, sources={n: d.digest((HERE / n).read_bytes()) for n in sources()},
                  objects=[r for r in rows if r["symbol"] in keep], records=records)
    text = json.dumps(result, indent=1) + "\n"
    if args.write:
        path.write_text(text)
        raw.write_bytes(blob)
    require(path.read_text() == text, "records.json differs")
    require(raw.read_bytes() == blob, "bodies.bin differs")
    print("node115", d.SHA)
    for r in records:
        size = r["end"] - r["start"]
        print(f"{r['name']} {r['start']:#x}..{r['end']:#x} raw {r['comparison']['raw_equal_bytes']}/{size}, "
              f"{len(r['relocations'])} operands placed, unwind equal ({r['trailing_nops']} bytes of padding)")
    print(len(records), "FDEs", sum(r["end"] - r["start"] for r in records), "bytes")


if __name__ == "__main__":
    main()
