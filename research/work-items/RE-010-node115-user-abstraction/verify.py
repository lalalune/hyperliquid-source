#!/usr/bin/env python3
"""RE-010. User abstraction across the three #115 switches."""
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

ARMS = (73, 76, 77)
AUTH = {"ad_val_ref": 0x2c00d20, "timed_ref": 0x54edf00}
UPDATE = {"ad_val_ref": 0x2c767d0, "timed_ref": 0x560eb10}
FLAGS = ["--crate-type", "bin", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def inputs():
    return {"main.rs": (HERE / "main.rs").read_bytes(),
            "other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def roots():
    for crate in AUTH:
        yield crate, "authorize", None, "authorize"
        for index in ARMS:
            if crate == "ad_val_ref":
                yield crate, "central", index, f"route_{index}"
                yield crate, "direct", index, f"inner_{index}"
            else:
                yield crate, "timed", index, f"inner_{index}"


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

    found = {}
    for crate in AUTH:
        families = [name for c, _, _, name in roots() if c == crate]
        with tempfile.TemporaryDirectory(dir=work) as temp:
            out = Path(temp)
            for name, blob in inputs().items():
                (out / name).write_bytes(blob)
            subprocess.run([*args, "--crate-name", crate, "main.rs"], cwd=out, check=True)
            for path in sorted(out.glob(f"{crate}.{crate}.*.rcgu.o")):
                obj = d.Object(path.read_bytes())
                for symbol, idx, value, size in obj.functions:
                    for name in families:
                        if not symbol.startswith(f"_ZN{len(crate)}{crate}{len(name)}{name}17h"):
                            continue
                        section = obj.sections[idx]["name"]
                        body = obj.data[section]
                        require(section == ".text." + symbol and value == 0 and size == len(body),
                                "function extent")
                        rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                               for off, kind, label, addend in obj.relocations(section)]
                        require((crate, name) not in found, "duplicate root")
                        found[crate, name] = symbol, body, rel
    require(found.keys() == {(c, n) for c, _, _, n in roots()}, "missing Rust root")
    return found


def expected(crate, kind):
    index = [("4hash17h", 4, 0x4717440), ("get_index_of", 4, 0x3ed25b0)]
    bounds = [("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620)]
    if kind == "authorize":
        return index + bounds
    prefix = f".text._ZN{len(crate)}{crate}"
    auth = (prefix + "9authorize17h", 4, AUTH[crate])
    update = (prefix + "6update17h", 4, UPDATE[crate])
    if kind != "central":
        return [auth, update]
    return ([("alias_override", 4, 0x2a8ab70)] + index + [("memcmp", 9, 0x64dfb50)] * 2 +
            [("6check117h", 4, 0x2c202b0), ("6check217h", 4, 0x2c206b0),
             auth, ("dying_next", 4, 0x2443a40), update] + bounds +
            [("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
             ("panic_in_cleanup", 9, 0x64df4c0)])


def check(crate, family, start, body, target, rel, bindings):
    require(len(body) == len(target), "wrong extent")
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    wanted = expected(crate, family)
    require(len(linked) == len(wanted) == len(rel), "operand count")
    for field, (marker, kind, address) in zip(rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4), "object relocation")
        require(linked.get(pos) == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(image):
    relative = image.relative()
    resolved = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    imports = {0x64dfb50: "memcmp"}
    seen = set()
    for pos, kind, addend, symbol in image.relocations():
        if pos in imports:
            require(kind == 6 and addend == 0, "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + symbol*24
            name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            require(image.blob[name:name+7] == imports[pos].encode() + bytes(1), "wrong import")
            seen.add(pos)
    require(seen == imports.keys(), "missing import")
    return {hex(k): hex(v) for k, v in resolved.items()} | {hex(k): v for k, v in imports.items()}



SITES = {
    0x2c767d0: {
        0x2c767e1: "mov r12d, r9d", 0x2c767e4: "mov ebp, r8d",
        0x2c76910: "cmp bpl, 2", 0x2c76d1a: "test r12b, r12b",
        0x2c76d1f: "cmp bpl, cl",
    },
    0x560eb10: {
        0x560eb21: "mov dword ptr [rsp + 0x18], r9d", 0x560eb26: "mov r13d, r8d",
        0x560ec51: "cmp r13b, 2", 0x560f073: "cmp byte ptr [rsp + 0x18], 0",
        0x560f138: "cmp r13b, dl",
    },
}


def check_updates(image):
    tables = {}
    for start, sites in SITES.items():
        _, end = image.exact_fde(start)
        body = image.blob[image.offset(start):image.offset(end)]
        ops = d.decode(body, start)
        for at, wanted in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}" == wanted, "update instruction")
        tables[hex(start)] = dict(end=end, sha256=d.digest(body), sites=sites)
    return tables


def entries(image):
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    dynamic = slots(image)
    updates = check_updates(image)
    entry = entries(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["crate"], r["root"]] = (r["source_symbol"],
                                               blob[pos:pos+r["end"]-r["start"]], r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for crate, family, index, root in roots():
        symbol, body, rel = objects[crate, root]
        if family == "authorize":
            va, call = AUTH[crate], None
            name = ("timed_" if crate == "timed_ref" else "") + "sub_account_owner"
            bindings[".text." + symbol] = va
        else:
            va, call, variant = entry[family, index]
            name = family + "_" + variant
            require(rel[7 if family == "central" else 0]["symbol"] ==
                    ".text." + objects[crate, "authorize"][0], "wrong authorization helper")
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(crate, family, va, body, target, rel, bindings)
        records.append(dict(crate=crate, family=family, index=index, name=name, root=root,
                            switch_call=call, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw), relocations=rel,
                            linked_operands=[a for _, _, a in expected(crate, family)],
                            comparison=metrics))
        print(f"{name:35} {va:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, crate_names=list(AUTH), cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, update_sites=updates,
                  totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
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
