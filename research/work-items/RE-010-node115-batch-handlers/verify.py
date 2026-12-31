#!/usr/bin/env python3
"""RE-010. Central batch handlers and downstream conversion and account state."""
import struct
import argparse
import re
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
SELECTORS = {2: 0x2784740, 3: 0x27852b0, 4: 0x2785a10}
SINKS = {2: 0x2cf02c0, 3: 0x2c2c470, 4: 0x2c2f7d0}
NAMES = {2: "batch_modify", 3: "cancel", 4: "cancel_by_cloid"}
FAMILIES = {f"route_{i}": i for i in SELECTORS}
INNER = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "--crate-name", "inner", "--crate-type", "rlib", "inner.rs"]
FLAGS = ["--crate-type", "bin", "--crate-name", "ad_val_ref", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


def inputs():
    return {name: (HERE / name).read_bytes() for name in ("main.rs", "inner.rs")} | {
        name: (SRC / name).read_bytes() for name in ("dispatch.rs",)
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


def expected(index):
    common = [("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
              ("get_index_of", 4, 0x3ed25b0)]
    if index == 2:
        common.extend([("7discard17h", 4, 0x42320d0), ("memcmp", 9, 0x64dfb50),
                       ("memcmp", 9, 0x64dfb50)])
    common.extend([("12collect_keys17h", 4, SELECTORS[index]), ("6check117h", 4, 0x2c202b0),
                   ("6check217h", 4, 0x2c206b0)])
    cleanup = ("dying_next", 4, 0x2443a40)
    if index == 2:
        common.extend([("5apply17h", 4, SINKS[index]), cleanup])
    else:
        common.extend([("_rjem_malloc", 9, 0x64df480), ("memcpy", 9, 0x64df508),
                       cleanup, ("6cancel17h", 4, SINKS[index])])
    common.extend([("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620)])
    if index != 2:
        common.append(("handle_error", 9, 0x64df498))
    return common + [("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
                     ("panic_in_cleanup", 9, 0x64df4c0)]


def prior_branch(body, target):
    """Compare branch destinations by instruction number across the 1-byte shift."""
    def sequence(data):
        ops = d.decode(data, 0)
        positions = {offset: pos for pos, offset in enumerate(ops)}
        parsed = []
        for at, ins in ops.items():
            op = ins.mnemonic
            if op.startswith("j"):
                dest = int(ins.op_str, 0)
                require(dest in positions, "invalid branch")
                parsed.append((op, positions[dest]))
            elif op == "call" or (op == "lea" and "rip" in ins.op_str):
                parsed.append((op, bytes(ins.bytes[:-4])))
            elif op == "nop":
                parsed.append((op,))
            else:
                parsed.append((op, bytes(ins.bytes)))
        return parsed, positions

    left, source = sequence(body)
    right, native = sequence(target)
    pos = native[0x227]
    require(pos == source[0x227] and left[pos-1] == ("test", bytes.fromhex("85c0")),
            "prior comparison")
    require(right[pos:pos+2] == [("je", native[0x4be]), ("jmp", native[0x237])] and
            left[pos:pos+2] == [("jne", source[0x236]), ("jmp", source[0x4be])] and
            native[0x4be] == source[0x4be] and native[0x237] == source[0x236],
            "unequal prior-key edges")
    require(left[:pos] == right[:pos] and left[pos+2:] == right[pos+2:], "other instruction")
    return dict(instructions=len(left), equal_edge=0x4be, unequal_edge=0x237,
                rebuilt_unequal_edge=0x236, changed_pair=0x227)


def check(index, start, body, target, rel, bindings):
    require(len(body) == len(target), "wrong extent")
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    wanted = expected(index)
    require(len(linked) == len(wanted) == len(rel), "operand count")
    for field, (marker, kind, address) in zip(rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4), "object relocation")
        require(linked.get(pos) == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
    metrics = d.compare(body, target, rel)
    if index == 2:
        require(len(metrics["non_relocation_difference_offsets"]) == 77, "difference count")
        prior_branch(body, target)
    else:
        require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(image):
    relative = image.relative()
    resolved = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x64df480: 0x6355830,
                0x64df498: 0x141e264, 0x64e5ae8: 0x421a520, 0x64e6a80: 0x421a3c0}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    imports = {0x64dfb50: "memcmp", 0x64df508: "memcpy"}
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


# Selected instructions beyond the three complete comparisons.
SITES = {
    0x2cf02c0: {
        0x2cf034d: "cmp rbp, 0x2711",
        0x2cf038c: "movzx ecx, byte ptr [r12 + 0x18]",
        0x2cf03da: "call 0x231cae0",
        0x2cf040e: "xor eax, eax",
    },
    0x231cae0: {
        0x231cbb1: "call 0x2702b60",
    },
    0x2702b60: {
        0x2702bb0: "mov rax, qword ptr [r12 + 0x10]",
        0x2702bc4: "movups xmm0, xmmword ptr [r12 + 0x18]",
        0x2702be8: "mov rax, qword ptr [r12 + 0x48]",
        0x2702c05: "movzx r9d, byte ptr [rbx]",
        0x2702c23: "call 0x2c26ca0",
        0x2702c86: "add r13, 0x70",
        0x2702c8a: "add r12, 0x50",
    },
    0x2c2c470: {
        0x2c2c491: "cmp r13, 0x2711",
        0x2c2c4e3: "call 0x231c580",
        0x2c2c4e8: "movzx eax, byte ptr [r12 + 0x18]",
        0x2c2c4fb: "mov rax, qword ptr [r15 + 0xb50]",
        0x2c2c502: "add rax, r13",
        0x2c2c505: "mov rcx, 0xffffffffffffffff",
        0x2c2c50c: "cmovae rcx, rax",
        0x2c2c510: "mov byte ptr [rsp + 6], 2",
        0x2c2c515: "cmovae rcx, rax",
        0x2c2c519: "mov qword ptr [r15 + 0xb50], rcx",
        0x2c2c523: "call qword ptr [rip + 0x38b95bf]",
        0x2c2c52b: "jne 0x2c2c53a",
        0x2c2c530: "call qword ptr [rip + 0x38ba54a]",
        0x2c2c538: "je 0x2c2c550",
        0x2c2c53a: "mov eax, dword ptr [r15 + 0x68]",
        0x2c2c53e: "mov dword ptr [r15 + 0x4290], eax",
        0x2c2c545: "mov rax, qword ptr [r15 + 0x60]",
        0x2c2c549: "mov qword ptr [r15 + 0x4288], rax",
        0x2c2c59b: "call 0x231d1c0",
    },
    0x2c2f7d0: {
        0x2c2f7ee: "cmp r13, 0x2711",
        0x2c2f84f: "call 0x231aec0",
        0x2c2f854: "movzx eax, byte ptr [r12 + 0x18]",
        0x2c2f867: "mov rax, qword ptr [r15 + 0xb50]",
        0x2c2f86e: "add rax, r13",
        0x2c2f871: "mov rcx, 0xffffffffffffffff",
        0x2c2f878: "cmovae rcx, rax",
        0x2c2f87c: "mov byte ptr [rsp + 6], 3",
        0x2c2f881: "cmovae rcx, rax",
        0x2c2f885: "mov qword ptr [r15 + 0xb50], rcx",
        0x2c2f88f: "call qword ptr [rip + 0x38b6253]",
        0x2c2f897: "jne 0x2c2f8a6",
        0x2c2f89c: "call qword ptr [rip + 0x38b71de]",
        0x2c2f8a4: "je 0x2c2f8bc",
        0x2c2f8a6: "mov eax, dword ptr [r15 + 0x68]",
        0x2c2f8aa: "mov dword ptr [r15 + 0x4290], eax",
        0x2c2f8b1: "mov rax, qword ptr [r15 + 0x60]",
        0x2c2f8b5: "mov qword ptr [r15 + 0x4288], rax",
        0x2c2f907: "call 0x231d1c0",
    },
    0x231c580: {
        0x231c620: "mov rcx, qword ptr [r13 + rax]",
        0x231c625: "mov edx, dword ptr [r13 + rax + 8]",
        0x231c62a: "mov dword ptr [r15 + rax*2], edx",
        0x231c62e: "mov byte ptr [r15 + rax*2 + 8], 0",
        0x231c634: "mov qword ptr [r15 + rax*2 + 0x10], rcx",
        0x231c644: "add rax, 0x10",
    },
    0x231aec0: {
        0x231af5f: "lea rcx, [r14 + 9]",
        0x231af70: "movups xmm0, xmmword ptr [r13]",
        0x231af75: "movaps xmmword ptr [rsp + 0x10], xmm0",
        0x231af7a: "mov edx, dword ptr [r13 + 0x10]",
        0x231af7e: "mov dword ptr [rcx - 9], edx",
        0x231af81: "mov byte ptr [rcx - 1], 1",
        0x231af85: "movaps xmm0, xmmword ptr [rsp + 0x10]",
        0x231af8a: "movups xmmword ptr [rcx], xmm0",
        0x231af90: "add rcx, 0x20",
        0x231af94: "add r13, 0x14",
    },
    0x231d1c0: {
        0x231d1dd: "imul rsi, r15, 0x70",
        0x231d27c: "call 0x2704e50",
    },
    0x2704e50: {
        0x2704f13: "add r14, 0x70",
        0x2704f17: "add rbx, 0x20",
        0x2704f26: "mov eax, dword ptr [rbx]",
        0x2704f38: "movups xmm0, xmmword ptr [rbx + 8]",
        0x2704f87: "call 0x2c6ad70",
    },
    0x42320d0: {
        0x42320d5: "movzx eax, word ptr [rdi]",
        0x423210b: "cmp eax, 0x15f",
        0x4232112: "add eax, 0xffffff10",
        0x4232117: "cmp eax, 0x19",
        0x423211a: "ja 0x423228a",
        0x423228a: "pop rbx",
    },
}


def check_sites(start, body):
    ops = d.decode(body, start)
    for va, expected_op in SITES[start].items():
        require(va in ops and ops[va].mnemonic + " " + ops[va].op_str == expected_op,
                f"downstream instruction {va:#x}")


def caller_set(image, start, body):
    compares = [i for i in d.decode(body, start).values() if i.mnemonic == "pcmpeqb"]
    require(len(compares) == 16, "comparison count")
    records = []
    for i in range(0, 16, 2):
        address = []
        for ins, register in zip(compares[i:i+2], ("xmm1", "xmm0"), strict=True):
            require(ins.op_str.startswith(register + ", xmmword ptr [rip "), "constant reference")
            address.append(ins.address + ins.size + struct.unpack_from("<i", ins.bytes, ins.size-4)[0])
        tail, head = map(image.offset, address)
        require(image.blob[tail+4:tail+16] == bytes(12), "comparison padding")
        key = image.blob[head:head+16] + image.blob[tail:tail+4]
        records.append(dict(va=start, head=address[1], tail=address[0], key=key.hex()))
    return records


def verify_sets(keys, source):
    rows = source.split("pub const EXPANDED_WINDOW_ADDRESSES:", 1)[1].split("];", 1)[0]
    data = bytes(int(v, 16) for v in re.findall(r"0x([0-9a-f]{2})\b", rows))
    require(len(data) == 19*20, "nonce set size")
    # Each source group is sorted. Keep the two target comparison orders explicit.
    order = [0, 2, 3, 6, 1, 4, 5, 7, 8, 13, 11, 9, 12, 15, 14, 10]
    require(len(set(keys)) == 16 and keys == [data[i*20:i*20+20] for i in order],
            "two caller sets")


def check_downstream(image):
    bodies = {}
    users = []
    for start in (*SITES, 0x421a520, 0x421a3c0):
        _, end = image.exact_fde(start)
        body = image.blob[image.offset(start):image.offset(end)]
        if start in SITES:
            check_sites(start, body)
        else:
            users.extend(caller_set(image, start, body))
        bodies[hex(start)] = dict(end=end, sha256=d.digest(body))
    verify_sets([bytes.fromhex(u["key"]) for u in users],
                (ROOT / "src/l1-shared/src/nonce_set.rs").read_text())
    return dict(bodies=bodies, tracked_users=users, sites=SITES,
                conversion_sha256=d.digest((SRC / "batches.rs").read_bytes()))


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    dynamic = slots(image)
    central = d.previous("router")
    downstream = check_downstream(image)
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
        va = int(central[index]["handler_va"], 0)
        _, end = image.exact_fde(va)
        name, sink = NAMES[index], SINKS[index]
        image.exact_fde(sink)
        image.exact_fde(SELECTORS[index])
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(index, va, body, target, rel, bindings)
        records.append(dict(index=index, name=name, root=root, start=va, end=end,
                            file_offset=image.offset(va), target_body_sha256=d.digest(target),
                            source_symbol=symbol, source_body_sha256=d.digest(body),
                            source_offset=len(raw), relocations=rel,
                            linked_operands=[a for _, _, a in expected(index)],
                            comparison=metrics))
        print(f"{name:29} {va:#x} -> {sink:#x}  raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        if index == 2:
            records[-1]["branch_check"] = prior_branch(body, target)
        raw.extend(body)
    qualified = [r for r in records if r["comparison"]["relocation_qualified"]]
    totals = {k: sum(r["comparison"][k] for r in qualified) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(qualified), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, inner_flags=INNER, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, downstream=downstream,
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
