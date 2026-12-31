#!/usr/bin/env python3
"""#115 fallible admission wrappers, including the EVM guard and linked call boundaries."""
import struct
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require
SRC = ROOT / "src/action-dispatch/src"
SELECTORS = {
    14: 0x27848b0, 36: 0x2785b80, 37: 0x2785b80, 38: 0x2785b80, 39: 0x2785b80,
    52: 0x2bdb5b0, 62: 0x245b670, 68: 0x2947ff0, 75: 0x23992e0,
    89: 0x2785b80, 91: 0x2a1eb80,
}
GUARD = 0x2399250
FAMILIES = {f"route_{i}": i for i in SELECTORS} | {"evm_guard": None}
INNER = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "--crate-name", "inner", "--crate-type", "rlib", "inner.rs"]
FLAGS = ["--crate-type", "bin", "--crate-name", "ad_val_ref", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def inputs():
    return {name: (HERE / name).read_bytes() for name in ("main.rs", "inner.rs")} | {
        name: (SRC / name).read_bytes() for name in ("dispatch.rs", "classifier.rs")
    } | {"other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def compile_handlers(deps):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        target = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, cwd=BASE, env=env, check=True)
        deps = target / "release/deps"
    deps = deps.resolve()
    args = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}"]
    for crate in ("eq_lib", "indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    args.extend(["--extern", "inner=libinner.rlib"])
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        for name, blob in inputs().items():
            (out / name).write_bytes(blob)
        subprocess.run(["rustc", "+1.95.0", *INNER], cwd=out, check=True)
        subprocess.run([*args, "main.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("ad_val_ref.ad_val_ref.*.rcgu.o")):
            obj = d.Object(path.read_bytes())
            for symbol, idx, value, size in obj.functions:
                for name in FAMILIES:
                    if not symbol.startswith(f"_ZN10ad_val_ref{len(name)}{name}17h"):
                        continue
                    section = obj.sections[idx]["name"]
                    body = obj.data[section]
                    require(section == ".text." + symbol and value == 0 and size == len(body),
                            "function extent")
                    rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                           for off, kind, label, addend in obj.relocations(section)]
                    require(name not in found, "duplicate root")
                    found[name] = symbol, body, rel
        require(found.keys() == FAMILIES.keys(), "missing Rust root")
        return found


def expected(index, sink):
    if index is None:
        return [("4send17h", 4, sink)]
    select = ("6orders17h" if index == 14 else
              "13choose_scalar17h" if SELECTORS[index] == 0x2785b80 else "6choose17h")
    delegated = ("7deposit17h" if index in (62, 91) else
                 "9evm_guard17h" if index == 75 else
                 "8sink_ref17h" if index in (37, 39, 52) else "8sink_val17h")
    calls = [("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
             ("get_index_of", 4, 0x3ed25b0)]
    if index == 52:
        calls.append(("5inner8classify17h", 9, 0x64e7a78))
    return calls + [
        ("memcmp", 9, 0x64dfb50), ("memcmp", 9, 0x64dfb50),
        (select, 4, SELECTORS[index]), ("6check117h", 4, 0x2c202b0),
        ("6check217h", 4, 0x2c206b0), (delegated, 4, sink),
        ("dying_next", 4, 0x2443a40), ("anon.", 2, 0x6493b30),
        ("panic_bounds_check", 9, 0x64df620), ("4drop17h", 4, 0x2474630),
        ("_Unwind_Resume", 4, 0x63f0a50), ("panic_in_cleanup", 9, 0x64df4c0)
    ]


def check(index, start, body, target, rel, sink, bindings):
    require(len(body) == len(target), "wrong extent")
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    wanted = expected(index, sink)
    require(len(linked) == len(wanted) == len(rel), "operand count")
    for field, (marker, kind, address) in zip(rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4), "object relocation")
        require(linked.get(pos) == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, "inconsistent symbol")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(image):
    slot, = [(kind, addend, symbol) for pos, kind, addend, symbol in image.relocations()
             if pos == 0x64dfb50]
    require(slot[:2] == (6, 0), "GLOB_DAT")
    sym = image.named[".dynsym"]["offset"] + slot[2]*24
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
    require(image.blob[name:name+7] == b"memcmp\0", "wrong comparison slot")
    resolved = {0x64e7a78: 0x36c30f0, 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab}
    for slot, target in resolved.items():
        require(image.relative().get(slot) == target, "wrong relative slot")
    return {hex(k): hex(v) for k, v in resolved.items()} | {"0x64dfb50": "memcmp"}


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    dynamic = slots(image)
    central = d.previous("router")
    arms = list(csv.DictReader((SWITCH / "arms.tsv").read_text().splitlines(), delimiter="\t"))
    direct = {int(r["index"]): r for r in arms if r["switch"] == "direct"}
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["root"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for root, index in FAMILIES.items():
        symbol, body, rel = objects[root]
        va = int(central[index]["handler_va"], 0) if index is not None else GUARD
        _, end = image.exact_fde(va)
        name = direct[index]["variant"] if index is not None else root
        sink = GUARD if index == 75 else int(direct[75 if index is None else index]["callee_va"], 0)
        image.exact_fde(sink)
        if index is not None:
            image.exact_fde(SELECTORS[index])
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(index, va, body, target, rel, sink, bindings)
        records.append(dict(index=index, name=name, root=root, start=va, end=end,
                            file_offset=image.offset(va), target_body_sha256=d.digest(target),
                            source_symbol=symbol, source_body_sha256=d.digest(body),
                            source_offset=len(raw), relocations=rel,
                            linked_operands=[a for _, _, a in expected(index, sink)],
                            comparison=metrics))
        print(f"{name:29} {va:#x} -> {sink:#x}  raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    guard = objects["evm_guard"][0]
    require(bindings.get(".text." + guard) == GUARD, "unbound EVM guard")
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, inner_flags=INNER, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
