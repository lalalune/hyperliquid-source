#!/usr/bin/env python3
"""Eleven #115 handlers with a single admission key. Relocations and destinations are separate checks."""
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
FAMILIES = {"dex_value": [7, 13, 42, 44, 48, 51], "dex_ref": [10, 32, 59], "outcome": [79, 88]}
FLAGS = ["--crate-type", "bin", "--crate-name", "ad_val_ref", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def sources():
    # Reuse the workspace's MIT harness types, allocator, key equality,
    # original alias/check boundaries and sink signatures. Replace the
    # previous zero-key entry points and use a real set of admission keys.
    main = (BASE / "ad_val_ref/src/main.rs").read_text()
    prefix, _ = main.split("#[inline(never)]\npub fn e2b_1087(")
    old = "pub type AuxMap = BTreeMap<(u64, u64), u8>;"
    require(prefix.count(old) == 1, "changed base harness")
    prefix = prefix.replace(old, "type AuxMap = BTreeSet<Key>;")
    prefix = prefix.replace("{BTreeMap, BTreeSet}", "BTreeSet")
    return prefix + (HERE / "handlers.rs").read_text()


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
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        (out / "main.rs").write_text(sources())
        shutil.copy(BASE / "ad_val_ref/src/other.rs", out / "other.rs")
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


def destinations(index, sink):
    return [0x2a8ab70, 0x4717440, 0x3ed25b0, 0x64dfb50, 0x64dfb50,
            0x243d590, 0x2c202b0, 0x2c206b0, sink, 0x2443a40, 0x6493b30,
            0x64df620, 0x2474630, 0x64df4c0,
            0x242a8d0 if index in (32, 48, 51, 59) else 0x2474630,
            0x63f0a50, 0x64df4c0]


def check(index, name, start, body, target, rel, sink):
    markers = ["alias_override", "4hash17h", "get_index_of", "memcmp", "memcmp",
               "insert_key", "check1", "check2", "sink_ref" if name == "dex_ref" else "sink_val",
               "dying_next", "anon.", "panic_bounds_check", "4drop17h", "panic_in_cleanup",
               "4drop17h", "_Unwind_Resume", "panic_in_cleanup"]
    require([r["kind"] for r in rel] == [4, 4, 4, 9, 9, 4, 4, 4, 4, 4, 2, 9, 4, 9, 4, 4, 9],
            "wrong relocation sequence")
    decoded = d.decode(target, start)
    linked = {ins.address + ins.size - 4 - start: d.dest(ins) for ins in decoded.values()
              if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str)}
    require(len(linked) == len(rel), "unexplained instruction operands")
    for r, marker, expected in zip(rel, markers, destinations(index, sink), strict=True):
        off = r["offset"]
        require(marker in r["symbol"] and r["width"] == 4 and r["addend"] == -4 and
                body[off:off+4] == bytes(4), "unexpected object relocation")
        require(linked.get(off) == expected, "wrong linked operand")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "mismatched non-relocation instruction")
    return metrics


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    arms = list(csv.DictReader((SWITCH / "arms.tsv").read_text().splitlines(), delimiter="\t"))
    direct = {int(r["index"]): r for r in arms if r["switch"] == "direct"}
    central = d.previous("router")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["name"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records = bytearray(), []
    for name, indices in FAMILIES.items():
        symbol, body, rel = objects[name]
        for index in indices:
            va = int(central[index]["handler_va"], 0)
            _, end = image.exact_fde(va)
            sink = int(direct[index]["callee_va"], 0)
            image.exact_fde(sink)
            require(int(direct[index]["shared_wrapper_call_va"], 0) + 1 == va + rel[8]["offset"],
                    "sink site differs from direct-switch cross reference")
            target = image.blob[image.offset(va):image.offset(end)]
            metrics = check(index, name, va, body, target, rel, sink)
            records.append(dict(index=index, name=name, start=va, end=end, file_offset=image.offset(va),
                                target_body_sha256=d.digest(target), source_symbol=symbol,
                                source_body_sha256=d.digest(body), source_offset=len(raw),
                                relocations=rel, linked_operands=destinations(index, sink),
                                comparison=metrics))
            print(f"{index:2} {name:10} {va:#x} -> {sink:#x}  "
                  f"raw {metrics['raw_equal_bytes']}/{len(body)}, "
                  f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-68}")
        raw.extend(body)
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "matched bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  compiled_source_sha256=d.digest(sources().encode()), capstone=d.capstone.__version__,
                  totals=totals, records=records)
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
    parser.add_argument("--deps", type=Path, help="reuse the locked workspace release/deps directory")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
