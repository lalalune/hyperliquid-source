#!/usr/bin/env python3
"""RE-010. Five empty-selection handlers across the three #115 switches."""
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

ARMS = (18, 56, 58, 65, 67)
CRATES = ("ad_val_ref", "timed_ref")
CALLS = {
    18: [("schedule", 0x2c2cb40, 0x5569580)],
    56: [("bole", 0x2c74e40, 0x560a550)],
    58: [("deploy", 0x2c58320, 0x55ce1c0)],
    65: [("entry", 0x2db5da0, 0x4dc91f0), ("or_default", 0x2424400, 0x4da56b0)],
    67: [("finalize", 0x2c544f0, 0x55c6460)],
}
FLAGS = ["--crate-type", "bin", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def inputs():
    return {"main.rs": (HERE / "main.rs").read_bytes(),
            "other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def roots():
    for crate in CRATES:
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
    for crate in CRATES:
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


def expected(crate, family, index):
    prefix = f".text._ZN{len(crate)}{crate}"
    calls = [(f"{prefix}{len(name)}{name}17h", 4, timed if family == "timed" else direct)
             for name, direct, timed in CALLS[index]]
    if family != "central":
        return calls
    lookup = [("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
              ("get_index_of", 4, 0x3ed25b0)]
    prior = [] if index == 18 else [("memcmp", 9, 0x64dfb50)] * 2
    check = [("6check117h", 4, 0x2c202b0), ("6check217h", 4, 0x2c206b0)]
    cleanup = [("dying_next", 4, 0x2443a40)]
    body = calls + cleanup if index in (58, 65) else cleanup + calls
    return (lookup + prior + check + body +
            [("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620),
             ("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
             ("panic_in_cleanup", 9, 0x64df4c0)])


def operands(code, base):
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def edges(code):
    # The first key comparison at +0x1a5 is followed by two jumps.
    # Return the target for zero, then the target for nonzero.
    ops = d.decode(code, 0)
    a = ops[0x1a7]
    b = ops[a.address + a.size]
    require(a.mnemonic in ("je", "jne") and b.mnemonic == "jmp"
            and b.address + b.size in (0x1ae, 0x1af), "prior-key jumps")
    pad = ops[b.address + b.size]
    require(pad.mnemonic == "nop" and pad.address + pad.size == 0x1b0, "alignment")
    pair = (int(a.op_str, 0), int(b.op_str, 0))
    return pair if a.mnemonic == "je" else pair[::-1]


def bole_difference(code, central, source):
    # Both stack adjustments use the same frame size.
    # The word and dword zero disjoint parts of the same six bytes.
    ops = d.decode(code, 0)
    sub, add, stores, slot = ((0xa, 0x4d6, 0x457, 0x40) if central else (1, 0xd3, 0x60, 0x20))
    frame = (0x118 if central else 0x90) + (0x10 if source else 0)
    for offset, name in ((sub, "sub"), (add, "add")):
        require(ops[offset].mnemonic == name and ops[offset].op_str == f"rsp, {frame:#x}", "frame")
    fields = [f"word ptr [rsp + {slot+6:#x}], 0", f"dword ptr [rsp + {slot+2:#x}], 0"]
    offset = stores
    for text in (fields[::-1] if source else fields):
        require(ops[offset].mnemonic == "mov" and ops[offset].op_str == text, "padding store")
        offset += ops[offset].size
    return {sub + 3, add + 3} | set(range(stores, offset))


def check(crate, family, index, start, body, target, rel, bindings):
    require(len(body) == len(target), "wrong extent")
    linked = operands(target, start)
    source = operands(body, 0)
    wanted = expected(crate, family, index)
    require(len(linked) == len(wanted) == len(rel) == len(source), "operand count")
    for (at, linked_value), field, (marker, kind, address) in zip(
            linked.items(), rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                and source[pos][0] == kind, "object relocation")
        require(linked_value == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
        require(pos == at, "relocation offset")
    metrics = d.compare(body, target, rel)
    if start == 0x2c1d590:
        require(edges(target) == edges(body) == (0x270, 0x1b5), "prior-key edges")
        require(all(0x1a7 <= x < 0x1b0 for x in metrics["non_relocation_difference_offsets"]),
                "non-relocation difference outside jumps")
    elif index == 56:
        native = bole_difference(target, family == "central", False)
        rebuilt = bole_difference(body, family == "central", True)
        require(native == rebuilt and set(metrics["non_relocation_difference_offsets"]) <= native,
                "non-relocation difference outside frame and padding")
    else:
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
    0x2c2cb40: {
        0x2c2cb51: "mov r12, r8", 0x2c2cb54: "mov r13, rcx",
        0x2c2cb57: "mov r14, rdx", 0x2c2cb79: "call 0x2a8ae60",
    },
    0x2c74e40: {
        0x2c74e5a: "movzx ebp, byte ptr [rcx + 0x18]",
        0x2c74e63: "mov r15, qword ptr [rcx + 0x10]",
        0x2c74e67: "movups xmm0, xmmword ptr [rcx]",
        0x2c74e72: "mov eax, dword ptr [rdx + 0x10]",
        0x2c74e7c: "movups xmm0, xmmword ptr [rdx]",
    },
    0x2c58320: {
        0x2c58331: "mov r15, r8", 0x2c58334: "mov qword ptr [rsp + 0x28], rcx",
        0x2c58339: "mov r14, rdx", 0x2c58585: "mov rcx, qword ptr [rsp + 0x28]",
        0x2c5858a: "mov eax, dword ptr [rcx + 0x10]",
        0x2c58594: "movdqu xmm0, xmmword ptr [rcx]",
    },
    0x2424400: {
        0x2424416: "cmp dword ptr [rdi], 1", 0x242442d: "mov byte ptr [rsp + 0x1c], 0",
    },
    0x2c544f0: {
        0x2c54501: "mov r13, r8", 0x2c54504: "mov r15, rcx",
        0x2c546e6: "mov rcx, qword ptr [r13]", 0x2c54860: "mov rax, qword ptr [r13 + 8]",
    },
    0x2c0ba40: {
        0x2c0bd52: "mov rcx, qword ptr [rax + 0x10]",
        0x2c0bd56: "cmp rcx, qword ptr [r14 + 0xb8]",
        0x2c0bd5d: "jae 0x2c0be8e", 0x2c0bd63: "movzx edx, byte ptr [rax + 0x18]",
        0x2c0bd67: "cmp qword ptr [rax], 0", 0x2c0bd6b: "je 0x2c0bf28",
        0x2c0bd71: "mov rax, qword ptr [rax + 8]", 0x2c0bd75: "mov si, 0x154",
        0x2c0bd79: "movabs rdi, 0xccccccccccccccb", 0x2c0bd83: "cmp rax, rdi",
        0x2c0bd86: "ja 0x2c0be92", 0x2c0bd8c: "mov esi, 1",
        0x2c0bd91: "test rax, rax", 0x2c0bd94: "jne 0x2c0bf2a",
        0x2c0bd9a: "mov si, 0x172", 0x2c0bd9e: "jmp 0x2c0be92",
        0x2c0be8e: "mov si, 0xfa", 0x2c0bf28: "xor esi, esi",
        0x2c0bf2a: "mov qword ptr [rsp + 0x20], rsi",
        0x2c0bf2f: "mov qword ptr [rsp + 0x28], rax",
        0x2c0bf34: "mov qword ptr [rsp + 0x30], rcx",
        0x2c0bf39: "mov byte ptr [rsp + 0x38], dl", 0x2c0bf52: "call 0x2c74e40",
    },
}


def check_sites(image):
    tables = {}
    starts = {a for group in CALLS.values() for _, direct, timed in group for a in (direct, timed)}
    for start in sorted(starts | SITES.keys()):
        sites = SITES.get(start, {})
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
    sites = check_sites(image)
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
                                               blob[pos:pos+r["source_bytes"]], r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for crate, family, index, root in roots():
        symbol, body, rel = objects[crate, root]
        va, call, variant = entry[family, index]
        name = family + "_" + variant
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(crate, family, index, va, body, target, rel, bindings)
        records.append(dict(crate=crate, family=family, index=index, name=name, root=root,
                            switch_call=call, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=rel,
                            linked_operands=[a for _, _, a in expected(crate, family, index)],
                            target_offsets=list(operands(target, va)),
                            comparison=metrics))
        print(f"{name:46} {va:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    qualified = [r["comparison"] for r in records if r["comparison"]["relocation_qualified"]]
    totals = {k: sum(r[k] for r in qualified) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(qualified), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, crate_names=list(CRATES), cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, checked_sites=sites,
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
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
