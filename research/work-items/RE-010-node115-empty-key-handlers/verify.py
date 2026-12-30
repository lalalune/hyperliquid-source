#!/usr/bin/env python3
"""Check six #115 empty-key wrappers and two abstraction handlers offline."""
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
# Root -> table index, name in the object at the final call, linked destination.
ROOTS = {
    "claim_rewards": (5, "claim", 0x2bfb830),
    "cvalidator": (17, "validator", 0x2c77640),
    "spot_user": (28, "spot", 0x2ceb570),
    "reassess_fees": (64, "fees", 0x2bed270),
    "agent_enable": (72, "abstraction", 0x2c767d0),
    "agent_set": (78, "abstraction", 0x2c767d0),
    "inner_enable": (72, "abstraction", 0x2c767d0),
    "inner_set": (78, "abstraction", 0x2c767d0),
}
FEE_WORDS = bytes.fromhex("1a40f600 00000000 00000000")
FEE_VA = 0x5ff7b8
FLAGS = ["--crate-type", "bin", "--crate-name", "ad_res_unit", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_res_unit"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_res_unit/Cargo.toml", "ad_res_unit/src/main.rs",
          "ad_res_unit/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def sources():
    # Retain the original allocator, admission ABI, traits and B-tree instantiation.
    main = (BASE / "ad_res_unit/src/main.rs").read_text(encoding="utf-8")
    prefix, tail = main.split("#[inline(never)]\nfn sink_res(")
    anchor = "#[inline(never)]\nfn use_into_iter_other("
    prefix += anchor + tail.split(anchor)[1].split("#[inline(never)]\npub fn e2b_1217(")[0]
    pad = "pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],"
    require(prefix.count(pad) == prefix.count("    PriorKey =") == 1, "base harness changed")
    prefix = prefix.replace(pad, "pub _pad1: [u8; 10], pub mode: u8, pub _pad2: [u8;0x3ca0-0xb9b],")
    prefix = prefix.replace("    PriorKey =", "    Mode = 0x91,\n    PriorKey =")
    return prefix + (HERE / "handlers.rs").read_text(encoding="utf-8")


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
        (out / "main.rs").write_text(sources(), encoding="utf-8")
        shutil.copy(BASE / "ad_res_unit/src/other.rs", out / "other.rs")
        subprocess.run([*args, "main.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("ad_res_unit.ad_res_unit.*.rcgu.o")):
            obj = d.Object(path.read_bytes())
            for symbol, idx, value, size in obj.functions:
                for name in ROOTS:
                    if not symbol.startswith(f"_ZN11ad_res_unit{len(name)}{name}17h"):
                        continue
                    section = obj.sections[idx]["name"]
                    body = obj.data[section]
                    require(section == ".text." + symbol and value == 0 and size == len(body),
                            "function extent")
                    rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                           for off, kind, label, addend in obj.relocations(section)]
                    require(name not in found, "duplicate root")
                    if name == "reassess_fees":
                        require(obj.data[rel[8]["symbol"]] == FEE_WORDS, "Rust fee data")
                    found[name] = symbol, body, rel
        require(found.keys() == ROOTS.keys(), "missing Rust root")
        return found


def bindings(name):
    index, sink, addr = ROOTS[name]
    call = (f"{len(sink)}{sink}17h", 4, addr)
    if name.startswith("inner_"):
        return [call]
    drop_next = ("dying_next", 4, 0x2443a40)
    middle = [drop_next, ("8REASSESS17h", 2, FEE_VA), call] if index == 64 else [call, drop_next]
    return [
        ("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
        ("get_index_of", 4, 0x3ed25b0), ("memcmp", 9, 0x64dfb50), ("memcmp", 9, 0x64dfb50),
        ("6check117h", 4, 0x2c202b0), ("6check217h", 4, 0x2c206b0), *middle,
        ("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620),
        ("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
        ("panic_in_cleanup", 9, 0x64df4c0),
    ]


def check_fee(words):
    require(words == FEE_WORDS, "wrong reassessment data")


def check(name, start, body, target, rel):
    expected = bindings(name)
    require(len(body) == len(target), "function size")
    require(len(rel) == len(expected), "wrong relocation count")
    decoded = d.decode(target, start)
    linked = {ins.address + ins.size - 4 - start: d.dest(ins) for ins in decoded.values()
              if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str)}
    require(len(linked) == len(rel), "unexplained instruction operands")
    for r, (marker, kind, dest) in zip(rel, expected, strict=True):
        off = r["offset"]
        require(marker in r["symbol"] and r["width"] == 4 and r["addend"] == -4 and
                r["kind"] == kind and body[off:off+4] == bytes(4), "unexpected object relocation")
        require(linked.get(off) == dest, "wrong linked operand")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "mismatched non-relocation instruction")
    return metrics


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    arms = list(csv.DictReader((SWITCH / "arms.tsv").read_text(encoding="utf-8").splitlines(), delimiter="\t"))
    direct = {int(r["index"]): r for r in arms if r["switch"] == "direct"}
    central = d.previous("router")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text(encoding="utf-8"))["records"]
        blob = bytes.fromhex(raw_path.read_text(encoding="utf-8"))
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["name"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records = bytearray(), []
    fee_offset = image.offset(FEE_VA)
    check_fee(image.blob[fee_offset:fee_offset + len(FEE_WORDS)])
    for name, (index, _, sink) in ROOTS.items():
        symbol, body, rel = objects[name]
        require(symbol.startswith(f"_ZN11ad_res_unit{len(name)}{name}17h"), "wrong root symbol")
        is_inner = name.startswith("inner_")
        va = int(direct[index]["callee_va"] if is_inner else central[index]["handler_va"], 0)
        _, end = image.exact_fde(va)
        image.exact_fde(sink)
        operands = [dest for _, _, dest in bindings(name)]
        site = va + rel[operands.index(sink)]["offset"] - 1
        if index in (72, 78):
            anchor = {72: (0x2c1ec1e, 0x2668eb3), 78: (0x2c1598b, 0x23999a1)}[index][is_inner]
            require(site == anchor, "abstraction call site")
        else:
            require(int(direct[index]["shared_wrapper_call_va"], 0) == site and
                    int(direct[index]["callee_va"], 0) == sink, "direct call cross reference")
        target = image.blob[image.offset(va):image.offset(end)]
        metrics = check(name, va, body, target, rel)
        records.append(dict(index=index, name=name, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            relocations=rel, linked_operands=operands, sink_site=site, comparison=metrics))
        print(f"{index:2} {name:15} {va:#x} -> {sink:#x}  "
              f"raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "matched bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  compiled_source_sha256=d.digest(sources().encode()), capstone=d.capstone.__version__,
                  fee_va=FEE_VA, fee_bytes=FEE_WORDS.hex(), totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse the locked workspace release/deps directory")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
