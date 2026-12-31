#!/usr/bin/env python3
"""#115 asset selection and error forwarding. Keep unequal byte comparisons visible."""
import re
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
KEYS = HERE.parent / "RE-010-node115-single-key-handlers" / "handlers.rs"
FAMILIES = {"isolated_margin": [37], "top_up": [38], "leverage": [39], "trailing_stop": [89],
            "vault_modify": [43], "outcome_deploy": [90]}
ASSETS = {37: 8, 38: 24, 39: 4, 89: 80}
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
    prefix = prefix.replace("Act(pub [u64; 4])", "Act(pub [u32; 22])")
    prefix = prefix.replace("Ok([u128; 7]) = 14,", "Unit = 14, Ok([u128; 7]) = 16,")
    keys, _ = KEYS.read_text().split("macro_rules! handler")
    return prefix + keys + (HERE / "handlers.rs").read_text()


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


def error_copy(block):
    # Propagate byte origins, including the two overlapping 16-byte transfers.
    # No external instructions, conditional paths or implicit writes are allowed.
    stack = {i: i for i in range(0x40, 0xb0)}
    output, regs = {}, {}
    for ins in block:
        require(ins.mnemonic in ("movups", "movaps", "movdqa", "movdqu"), "unexpected copy opcode")
        mem, vec = ins.op_str.split(", ")
        load = mem.startswith("xmm") and "ptr" not in mem
        if load:
            mem, vec = vec, mem
        op = re.fullmatch(r"xmmword ptr \[(rsp|rbx) \+ (0x[0-9a-f]+)\]", mem)
        require(op and vec in {"xmm0", "xmm1", "xmm2", "xmm3"}, "unknown transfer")
        base, pos = op[1], int(op[2], 0)
        if ins.mnemonic in ("movdqa", "movaps"):
            require(pos % 16 == 0, "unaligned vector copy")
        if load:
            require(base == "rsp" and all(i in stack for i in range(pos, pos+16)), "undefined vector input")
            regs[vec] = [stack[i] for i in range(pos, pos+16)]
        else:
            require(vec in regs, "undefined register")
            if base == "rsp":
                require(0x100 <= pos <= 0x10e, "wrong scratch destination")
            dest = output if base == "rbx" else stack
            for i, origin in enumerate(regs[vec], pos):
                require(i not in dest or dest[i] == origin, "inconsistent overlapping copy")
                dest[i] = origin
    require(output == {i: i + 0x30 for i in range(0x12, 0x80)}, "wrong error byte origin")


def asset_path(code, index, rel):
    # Compare all non-copy instructions in order. Resolve jumps to instruction
    # numbers because the schedules differ in length before the loop alignment.
    insns = list(d.decode(code, 0).values())
    offsets = {i.address: n for n, i in enumerate(insns)}
    choose = offsets[rel[5]["offset"] - 1]
    ops = [i.mnemonic + " " + i.op_str for i in insns]
    field = hex(ASSETS[index]) if ASSETS[index] >= 10 else str(ASSETS[index])
    require(ops[choose-7:choose] == [
        f"mov eax, dword ptr [rbp + {field}]", "mov qword ptr [rsp + 0x28], 0",
        "mov qword ptr [rsp + 0x30], 1", "mov dword ptr [rsp + 0x38], eax",
        "mov qword ptr [rsp + 0x20], r14", "lea rdi, [rsp + 0x40]", "lea rsi, [rsp + 0x20]"],
        "wrong asset iterator")
    require(ops[choose+1:choose+3] == ["movzx eax, word ptr [rsp + 0x40]", "cmp eax, 0x1a2"]
            and insns[choose+3].mnemonic == "jne", "selector result test")
    first = offsets[int(insns[choose+3].op_str, 0)]
    last = first + 18
    error_copy(insns[first:last])
    require(ops[last:last+2] == ["mov word ptr [rbx + 0x10], ax", "mov byte ptr [rbx], 0xf"],
            "wrong forwarded tag")
    end = insns[last+2]
    require(end.mnemonic == "jmp" and ops[offsets[int(end.op_str, 0)]] == "add rsp, 0x128",
            "error path does not exit")
    path = []
    for n, ins in enumerate(insns):
        if first <= n < last:
            continue
        if ins.mnemonic.startswith("j"):
            dest = offsets.get(int(ins.op_str, 0))
            require(dest is not None and not first < dest < last, "invalid branch destination")
            path.append((ins.mnemonic, dest))
        elif ins.mnemonic == "nop":
            path.append("nop")
        else:
            path.append(bytes(ins.bytes))
    return path


def compare_forwarding(index, body, target, rel):
    # This separate structural check never changes the registered byte metrics.
    linked = bytearray(target)
    for item in rel:
        pos = item["offset"]
        linked[pos:pos+4] = bytes(4)
    if index in ASSETS:
        require(asset_path(body, index, rel) == asset_path(bytes(linked), index, rel),
                "non-copy path differs")
    if index == 90:
        # Source writes the result tag locally. Node shares the identical store
        # and return edge with the rejection after the prior-key lookup.
        start = 0x438
        require(body[:start] == linked[:start] and body[start+5:] == linked[start+5:],
                "difference outside shared tail")
        src = d.decode(body, 0)
        dst = d.decode(bytes(linked), 0)
        jump = dst[start]
        require(jump.mnemonic == "jmp" and jump.op_str == "0x263", "wrong shared tail")
        for table, pos in ((src, start), (dst, 0x263)):
            store = table[pos]
            edge = table[pos + store.size]
            require(store.mnemonic == "mov" and store.op_str == "byte ptr [rbx], 0xf" and
                    edge.mnemonic == "jmp" and edge.op_str == "0x473", "wrong forwarded tag")
        require(dst[0x473].mnemonic == "mov" and dst[0x473].op_str == "rax, rbx", "return pointer")


def destinations(index, sink):
    scalar = index in ASSETS
    return [0x2a8ab70, 0x4717440, 0x3ed25b0, 0x64dfb50, 0x64dfb50,
            0x2785b80 if scalar else 0x243d590, 0x2c202b0, 0x2c206b0, sink, 0x2443a40,
            0x6493b30, 0x64df620, 0x2474630,
            *([] if scalar else [0x64df4c0, 0x2474630]), 0x63f0a50, 0x64df4c0]


def check(index, name, start, body, target, rel, sink):
    scalar = index in ASSETS
    require(len(body) == len(target), "wrong extent")
    marker = "5vault17h" if index == 43 else "sink_ref" if index in (37, 39) else "sink_val"
    markers = ["alias_override", "4hash17h", "get_index_of", "memcmp", "memcmp",
               "6choose17h" if scalar else "insert_key", "check1", "check2", marker,
               "dying_next", "anon.", "panic_bounds_check", "4drop17h",
               *([] if scalar else ["panic_in_cleanup", "4drop17h"]), "_Unwind_Resume", "panic_in_cleanup"]
    require([r["kind"] for r in rel] == [4, 4, 4, 9, 9, 4, 4, 4, 4, 4, 2, 9, 4,
                                       *([] if scalar else [9, 4]), 4, 9], "relocation sequence")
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
    require(metrics["relocation_qualified"] == (index == 43), "qualification changed")
    compare_forwarding(index, body, target, rel)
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
                  f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "compared bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  compiled_source_sha256=d.digest(sources().encode()), capstone=d.capstone.__version__,
                  key_source_sha256=d.digest(KEYS.read_bytes()), totals=totals, records=records)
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
