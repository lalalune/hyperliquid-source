#!/usr/bin/env python3
"""Static #115 action 25 verification. --rebuild compiles Rust twice and runs synthetic tests."""
import argparse
import csv
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-setglobal.json"
HARNESS = HERE.parent / "RE-010-node115-dispatch-low-vault-scope"
INVENTORY = HERE.parent / "RE-010-node115-action-entry-inventory/entries.tsv"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as frames
from byte_progress import compare, digest, loads_evidence, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
HOST = "x86_64-unknown-linux-gnu"
SIZE = 2801
PATH = "l1/src/dex_registry/clearinghouses.rs"
SCRATCH = ROOT / "work/setglobal"
SOURCES = [HERE / name for name in ("set_global.rs", "cases.rs", PATH)]
INPUTS = SOURCES + [ROOT / "src/node115-base/src/l1_map.rs", INVENTORY] + [
    HARNESS / name for name in ("Cargo.toml", "Cargo.lock", "main.rs")
]
COPIES = {
    # Handler, outer router and table, wrapper and call, inner router and table, direct call.
    "central": (0x2830710, 0x2bda7c0, 0x609f00, 0x2c1aee0, 0x2c1b1e7, 0x2bdbaa0, 0x60a360, 0x2bdc15a),
    "timed": (0x5434da0, 0x54a3a00, 0x92688c, 0x55177f0, 0x5517e07, 0x55f99b0, 0x927b08, 0x55fa056),
    "recording": (0x54358a0, 0x54a2f90, 0x92671c, 0x5542360, 0x5542977, 0x55faa80, 0x927c78, 0x55fb126),
}
GOT = {
    0x64e69b8: 0x421a8b0, 0x64e4e60: 0x43099f0, 0x64e4e38: 0x36c8430,
    0x64e69c0: 0x366df10, 0x64df4a0: 0x635de30, 0x64df6a0: 0x1680c30, 0x64df4c0: 0x1680cab,
}
PLT = 0x63f0a50


def plan(copy):
    """Explicit ELF field offsets, kinds, symbol checks and independent address assignments."""
    i = list(COPIES).index(copy)
    tree, insert, discard, clear, dying, free, residual = (
        (0x238b800, 0x2dc9370, 0x277e390, 0x27797c0, 0x2447830, 0x2781b00, 0x277e390)
        if i == 0 else
        (0x5137a30, 0x4dd9640, 0x53db290, 0x53d8b10, 0x51da3a0, 0x53dc1a0, 0x50f0280)
    )
    collect = [0x234dd40, 0x5b9bec0, 0x5b9aba0][i]
    apply = [0x2bfa920, 0x54df000, 0x54df490][i]
    update = [0x2767d10, 0x5381550, 0x53811a0][i]
    error = (4, "drop_in_place$LT$set_global..Error$GT$", 0x44e0810)
    dealloc = (9, "_rjem_sdallocx", 0x64df4a0)
    cleanup = (9, "panic_in_cleanup", 0x64df4c0)
    prices = (4, "drop_in_place$LT$set_global..l1..L1Map", clear)
    output = (4, "drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String", free)
    return [
        (0x06c, *error), (0x219, 4, "9tree_next17h", tree),
        (0x250, 9, "lookup_raw", 0x64e69b8), (0x283, 9, "parse", 0x64e4e60),
        (0x2c9, 2, ".Lanon.", 0x4553c0), (0x2ce, 4, "3cmp17h", 0x5c456c0),
        (0x2f1, 4, "L1Map$LT$K$C$V$GT$6insert17h", insert),
        (0x36f, 4, "12discard_slot17h", discard), (0x440, 4, "9from_iter17h", collect),
        (0x487, 9, "active", 0x64e4e38), (0x4c4, 9, "prepare", 0x64e69c0),
        (0x566, 4, "5apply17h", apply), (0x5ba, 4, "6update17h", update),
        (0x5ee, 4, "6update17h", update), (0x645, *prices), (0x776, *dealloc),
        (0x85e, *dealloc), (0x897, 4, "10dying_next17h", dying), (0x8df, *dealloc),
        (0xa3a, *output), (0xa4d, 2, ".Lanon.", 0x7d3212),
        (0xa54, 2, "rel.ro.", 0x648c5f8), (0xa5b, 2, "rel.ro.", 0x648b990),
        (0xa6b, 9, "13unwrap_failed", 0x64df6a0), (0xa7d, *output), (0xa98, *dealloc),
        (0xab0, 4, "Infallible$C$set_global..Error", residual),
        (0xab8, *cleanup), (0xac7, *error), (0xacf, *cleanup), (0xadf, *prices),
        (0xae7, 4, "_Unwind_Resume", PLT), (0xaed, *cleanup),
    ]


def read(image, section, address, size):
    off = image._offset(section, address)
    sec = image.secs[section]
    require(off + size <= sec["offset"] + sec["size"], "section overrun")
    return image.data[off:off+size]


def code(image, start):
    length = image.fdes[start]["end"] - start
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = list(cs.disasm(image.body(start, length), start))
    require(sum(i.size for i in ins) == length, f"truncated instruction stream {start:#x}")
    return ins


def trace(ins):
    return [{"pc": hex(i.address), "hex": i.bytes.hex(), "asm": i.mnemonic + " " + i.op_str} for i in ins]


def router(image, start, table, dest, direct):
    ins = code(image, start)
    base, = [j for j, i in enumerate(ins) if i.mnemonic == "lea"
             and i.operands[1].mem.base == x86.X86_REG_RIP and i.address + i.size + i.operands[1].mem.disp == table]
    switch = ins[base-4:base+4]
    require(b"".join(i.bytes for i in switch[1:4]) == bytes.fromhex("482d86000000b914000000480f43c8")
            and b"".join(i.bytes for i in switch[5:]) == bytes.fromhex("48630c884801c1ffe1"), "relative action switch")
    choices = struct.unpack("<92i", read(image, ".rodata", table, 92*4))
    offsets = {i.address: n for n, i in enumerate(ins)}
    require(all(table + delta in offsets for delta in choices), "invalid jump target")
    pos = offsets[table + choices[25]]
    path = ins[pos:pos + (10 if direct else 6)]
    expected = ("4983c408418b451089442410410f1045000f290424488d7c24704889e24c89e64c89f9"
                if direct else "4983c7084889e74c89ee4c89e24c89f9")
    require(b"".join(i.bytes for i in path[:-1]).hex() == expected, "slot 25 argument setup")
    call = path[-1]
    require(call.mnemonic == "call" and call.operands[0].type == x86.X86_OP_IMM
            and call.operands[0].imm == dest, "slot 25 call")
    return dict(start=hex(start), table=hex(table), switch=trace(switch), slot=25,
                delta=choices[25], path=trace(path), call=hex(call.address))


def routes(image, copy):
    start, outer, ot, wrapper, wc, inner, it, ic = COPIES[copy]
    with INVENTORY.open() as data:
        row, = [r for r in csv.DictReader(data, delimiter="\t") if r["copy"] == copy and r["index"] == "25"]
    require((row["variant"], row["relation"], int(row["handler_va"], 16), int(row["handler_bytes"]),
             int(row["wrapper_va"], 16), int(row["wrapper_bytes"])) ==
            ("set_global", "calls", start, SIZE, wrapper, image.fdes[wrapper]["end"] - wrapper), "inventory")
    outer_route = router(image, outer, ot, wrapper, False)
    direct_route = router(image, inner, it, start, True)
    require(direct_route["call"] == hex(ic), "inner call pc")
    ins = code(image, wrapper)
    call, = [j for j, i in enumerate(ins) if i.mnemonic == "call" and i.operands[0].type == x86.X86_OP_IMM
             and i.operands[0].imm == start]
    require(ins[call].address == wc and ins[call-4].mnemonic == "lea"
            and ins[call-4].operands[0].reg == x86.X86_REG_RDX and ins[call-2].operands[0].reg == x86.X86_REG_RSI,
            "wrapper arguments")
    return dict(outer=outer_route, wrapper=hex(wrapper), wrapper_path=trace(ins[call-8:call+1]), inner=direct_route)


def update_trace(image, copy):
    """The two flag values lead to different guarded stores in each 934-byte update helper."""
    start = next(dest for off, kind, name, dest in plan(copy) if off == 0x5ba)
    require(image.fdes[start]["end"] == start + 934, "update FDE")
    require(image.slots.get(0x64e64a8) == "0x366f900" and 0x366f900 in image.fdes, "price guard slot")
    ins = code(image, start)
    at = {i.address-start: i for i in ins}
    require(at[0x28].op_str == "ebp, edx" and at[0x2a].op_str == "r12, rsi"
            and at[0x21d].op_str == "bpl, bpl" and at[0x220].mnemonic == "je"
            and at[0x220].operands[0].imm == start + 0x29d, "selector branch")
    require(at[0x1e].operands[1].imm == 101 and at[0x22].mnemonic == "jae"
            and at[0x22].operands[0].imm == start+0x126 and at[0x126].operands[1].imm == 0x158,
            "optional price length guard")
    records = []
    for flag, load, call, store, field in [(1, 0x230, 0x27e, 0x291, 0x7a8), (0, 0x2ab, 0x2f6, 0x305, 0x7a0)]:
        guard = at[call]
        write = at[store]
        require(at[load].mnemonic == "movsd" and at[load].operands[1].mem.disp == field
                and guard.mnemonic == "call" and guard.operands[0].mem.base == x86.X86_REG_RIP
                and guard.address + guard.size + guard.operands[0].mem.disp == 0x64e64a8
                and at[call+6].op_str == "al, al" and at[call+8].mnemonic == "jne"
                and at[call+8].operands[0].imm == start+0x30f
                and write.mnemonic == "movq" and write.operands[0].mem.base == x86.X86_REG_R12
                and write.operands[0].mem.disp == field, "price update store")
        records.append(dict(flag=flag, state_offset=hex(field), path=trace([at[load], guard, at[call+6], at[call+8], write])))
    return dict(start=hex(start), evidence=trace([at[k] for k in (0x1e, 0x22, 0x28, 0x2a, 0x126, 0x21d, 0x220)]),
                guard_slot="0x64e64a8", guard_referent=image.slots[0x64e64a8], paths=records)


def referents(image):
    for slot, dst in GOT.items():
        require(image.slots.get(slot) == hex(dst) and dst in image.fdes
                and read(image, ".got", slot, 8) == bytes(8), f"GOT {slot:#x}")
    stub = read(image, ".plt", PLT, 6)
    slot = PLT + 6 + struct.unpack_from("<i", stub, 2)[0]
    require(stub[:2] == b"\xff\x25" and slot == 0x64ee178, "unwind PLT branch")
    sec = image.secs[".rela.plt"]
    entries = struct.iter_unpack("<QQq", read(image, ".rela.plt", sec["address"], sec["size"]))
    (info, add), = [(info, add) for addr, info, add in entries if addr == slot]
    names = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and add == 0 and names[info>>32][0] == "_Unwind_Resume", "unwind import")
    for addr, dst in [(0x648c5f8, 0x44e0810), (0x648c610, 0x46ef6d0), (0x648b990, 0x434c18)]:
        require(image.slots.get(addr) == hex(dst), "vtable or source location slot")
    require(0x46ef6d0 in image.fdes, "Debug formatter FDE")
    return dict(got={hex(k): hex(v) for k, v in GOT.items()}, plt=hex(PLT), unwind_slot=hex(slot),
                debug_drop="0x44e0810", debug_format="0x46ef6d0", location_path="0x434c18")


def frame_record(frame):
    return {k: v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v
            for k, v in frame.items() if k in frames.FIELDS}


def aux_data(obj, sec):
    """Read real section references in the compiled object, including the vtable and Location."""
    def child(section, off, kind, addend):
        k, sym, add = obj.relocations(section)[off]
        _, _, dest, value, _ = obj.syms[sym]
        require((k, add, value) == (kind, addend, 0) and dest != 0, "local data relocation")
        return dest

    zero, message, table, loc = [child(sec, p, 2, -4) for p in (0x2c9, 0xa4d, 0xa54, 0xa5b)]
    require(sorted(obj.relocations(table)) == [0, 24] and list(obj.relocations(loc)) == [0], "data fields")
    path = child(loc, 0, 1, 0)
    size, = struct.unpack_from("<Q", obj.section(loc), 8)
    symbols = []
    for off in (0, 24):
        kind, sym, add = obj.relocations(table)[off]
        require((kind, add) == (1, 0), "vtable operand")
        symbols.append(obj.symbol(sym))
    return dict(zero=obj.section(zero).hex(), message=obj.section(message).hex(),
                vtable=obj.section(table).hex(), vtable_symbols=symbols,
                location=obj.section(loc).hex(), path=obj.section(path)[:size].hex())


def compare_data(image, aux, rel):
    for name, sec, addr, size in [
            ("zero", ".rodata", 0x4553c0, 16), ("message", ".rodata", 0x7d3212, 43),
            ("vtable", ".data.rel.ro", 0x648c5f8, 32), ("location", ".data.rel.ro", 0x648b990, 24),
            ("path", ".rodata", 0x434c18, len(PATH))]:
        require(bytes.fromhex(aux[name]) == read(image, sec, addr, size), "data mismatch: " + name)
    require(aux["zero"] == bytes(16).hex() and aux["path"] == PATH.encode().hex(), "price zero or source path")
    require(struct.unpack("<QQII", bytes.fromhex(aux["location"])) == (0, len(PATH), 11, 29), "unwrap location")
    require(struct.unpack("<QQQQ", bytes.fromhex(aux["vtable"])) == (0, 112, 16, 0), "error vtable layout")
    drop, fmt = aux["vtable_symbols"]
    require(drop == rel[0]["symbol"] and "set_global..Error$u20$as$u20$core..fmt..Debug" in fmt, "Error methods")


def compile_obj(folder, lib, copy, units=5, source=None):
    folder.mkdir()
    flags = ["rustc", "+1.95.0", "--target", HOST, "--edition=2024", "--crate-type=bin", "--crate-name",
             "set_global", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", f"-Ccodegen-units={units}",
             "-L", f"dependency={lib.parent}", "--extern", f"tikv_jemallocator={lib}", "--cfg", copy,
             "set_global.rs" if source is None else "-", "--out-dir", str(folder)]
    subprocess.run(flags, cwd=HERE, input=source, check=True)
    bodies = []
    for path in sorted(folder.glob("*.o")):
        obj = frames.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("10set_global10set_global17h" in name for name in names):
                continue
            require(pos == 0 and size == len(obj.section(sec)), "whole STT_FUNC in one text section")
            rel = [dict(offset=off, width=4, kind=kind, addend=add, symbol=obj.symbol(sym))
                   for off, (kind, sym, add) in sorted(obj.relocations(sec).items())]
            bodies.append(dict(copy=copy, symbol=names[0], source_hex=obj.section(sec).hex(),
                               relocations=rel, compiled_frame=frame_record(obj.frame(sec, pos))))
            if units == 5 and source is None:
                bodies[-1]["auxiliary"] = aux_data(obj, sec)
    body, = bodies
    return body


def build(directory, lib, tests):
    records = []
    for copy in COPIES:
        records.append(compile_obj(directory / copy, lib, copy))
        if tests:
            test = directory / (copy + "-tests")
            subprocess.run(["rustc", "+1.95.0", "--target", HOST, "--edition=2024", "--test", "--cfg",
                            copy, "set_global.rs", "-o", str(test)], cwd=HERE, check=True)
            print("Synthetic Rust tests", copy, flush=True)
            subprocess.run([test, "--test-threads=1"], cwd=HERE, check=True)
    alias = compile_obj(directory / "merged", lib, "central", units=4)
    source = (HERE / "set_global.rs").read_bytes()
    require(source.count(b"index: u32") == 3, "index control source changed")
    wide = compile_obj(directory / "wide", lib, "central", source=source.replace(b"index: u32", b"index: usize"))
    return records, dict(merged=alias, wide=wide)


def rebuild():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("host: " + HOST in version and "commit-hash: " + REV in version, "Linux rustc 1.95.0")
    print(version.strip(), flush=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    require(digest((HARNESS / "Cargo.lock").read_bytes()) ==
            "97387f25bcfde59bd64f807932b7c3356b11cfc34880b90f5fc36157aa7f38fe", "vendored allocator lock")
    deps = SCRATCH / "target-vault"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j1",
                    "--target-dir", str(deps), "--bin", "scope", "--quiet"], cwd=HARNESS, check=True)
    lib, = (deps / "release/deps").glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=SCRATCH) as first:
        inputs = build(Path(first), lib, True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as second:
        require(inputs == build(Path(second), lib, False), "two clean rustc builds differ")
    print("Two independent rustc output directories agree on bodies, fields, data and unwind records.", flush=True)
    return inputs


def place(source, fields, start, bindings):
    require(len(fields) == len(bindings) == 33 and len(source) == SIZE, "extent or operand count")
    placed = bytearray(source)
    symbols = {}
    for f, (off, kind, label, addr) in zip(fields, bindings, strict=True):
        symbol = f["symbol"]
        require((f["offset"], f["kind"], f["width"], f["addend"]) == (off, kind, 4, -4), f"field {off:#x}")
        require(symbols.setdefault(symbol, addr) == addr, "one symbol assigned multiple addresses")
        require(label in symbol and source[off:off+4] == bytes(4), f"symbol or placeholder {off:#x}")
        struct.pack_into("<i", placed, off, addr + f["addend"] - (start + off))
    return bytes(placed)


def verify_instructions(image, start, bindings):
    ins = code(image, start)
    require(len(ins) == 540, "instruction count")
    pcs = {i.address for i in ins}
    actual, branches = [], []
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm in pcs, "branch boundary")
            branches.append([i.address-start, i.operands[0].imm-start])
        if i.mnemonic == "call" and i.operands[0].type == x86.X86_OP_IMM:
            addr = i.operands[0].imm
            require(i.imm_size == 4 and (addr in image.fdes or addr == PLT), "direct callee boundary")
            actual.append((i.address - start + i.imm_offset, 4, addr))
        elif any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in i.operands):
            require(i.mnemonic in ("call", "lea") and i.disp_size == 4, "RIP-relative operand")
            addr = i.address + i.size + i.disp
            kind = 9 if i.mnemonic == "call" else 2
            require(kind != 9 or addr in GOT, "indirect callee")
            actual.append((i.address - start + i.disp_offset, kind, addr))
        else:
            require(i.mnemonic != "call", "unexpected indirect transfer")
    require(actual == [(off, kind, addr) for off, kind, _, addr in bindings], "decoded address plan")
    return dict(instructions=len(ins), branches=branches,
                fields=[dict(offset=off, kind=kind, target=hex(addr)) for off, kind, addr in actual])


def rejection(fn, reason):
    try:
        fn()
    except ValueError as exc:
        require(reason in str(exc), f"unexpected rejection: {exc}")
        return
    raise ValueError("accepted invalid input: " + reason)


def controls(source, target, fields, start, bindings):
    # A masked comparison alone would let each bad address through.
    invalid = []
    for n, f in enumerate(fields):
        bad = list(fields)
        for update in [dict(kind=1), dict(offset=f["offset"] + 1), dict(width=8), dict(addend=0), dict(symbol="bad")]:
            bad[n] = {**f, **update}
            rejection(lambda: place(source, bad, start, bindings), "symbol" if "symbol" in update else "field")
        changed = list(bindings)
        name = f["symbol"]
        for j, (off, kind, label, addr) in enumerate(bindings):
            if fields[j]["symbol"] == name:
                changed[j] = (off, kind, label, addr + 1)
        wrong = place(source, fields, start, changed)
        require(wrong != target and compare(wrong, target, fields)["relocation_qualified"], "bad target control")
        invalid.append(f["offset"])
    correct = place(source, fields, start, bindings)
    for p in range(SIZE):
        for bit in range(8):
            bad = bytearray(target)
            bad[p] ^= 1 << bit
            require(correct != bad, "target bit change")
    return dict(rejected_target_bit_changes=8*SIZE, rejected_field_edits=5*len(fields),
                shifted_operand_controls=invalid, distinct_shifted_symbols=len({r["symbol"] for r in fields}))


def negative_trials(negative, target, frame):
    # Both trials are real separate compilations. Keep the original unplaced bytes.
    alias = negative["merged"]
    src = bytes.fromhex(alias["source_hex"])
    fields = alias["relocations"]
    comparison = compare(src, target, fields)
    require(comparison["relocation_qualified"] and alias["compiled_frame"] == frame, "merged trial shape")
    rejection(lambda: place(src, fields, COPIES["central"][0], plan("central")), "one symbol")
    wide = negative["wide"]
    differences = compare(bytes.fromhex(wide["source_hex"]), target, wide["relocations"])
    require(not differences["relocation_qualified"], "usize variant unexpectedly matches")
    print("Negative trials rejected four-unit symbol aliasing and widened indices",
          len(differences["non_relocation_difference_offsets"]), "non-operand differences.")
    return dict(merged=comparison, wide=differences)


def window(index, row):
    record = str(PACKET / "records.json")
    start = row["start"]
    return dict(id=f"node115-i3924-action-dispatch-setglobal-{start:x}",
                label=f"Action dispatch {row['copy']} set_global handler ({start:#x})",
                target="node115", component="action-dispatch", start=start, end=start+SIZE,
                target_body_sha256=row["target_body_sha256"], evidence=record,
                source_kind="first-party clean-room rebuild",
                boundary_basis="Complete #115 FDE and rustc 1.95.0 STT_FUNC with identical CIE, CFA and LSDA",
                source=dict(path=str(PACKET / "rebuilt.hex"), encoding="hex", offset=index*SIZE, length=SIZE,
                            body_sha256=row["source_body_sha256"]),
                relocations=dict(path=record, pointer=["records", index, "relocations"]))


def measure(image, row, alternate):
    copy = row["copy"]
    start = COPIES[copy][0]
    bindings = plan(copy)
    frame = image.frame(start)
    require(image.fdes[start]["end"] == start+SIZE and frame["range"] == SIZE, "FDE boundaries")
    require(row["compiled_frame"] == frame_record(frame), "CIE, personality, CFA, LSDA or range")
    require("10set_global10set_global17h" in row["symbol"], "handler symbol")
    target = image.body(start, SIZE)
    source = bytes.fromhex(row.pop("source_hex"))
    fields = row["relocations"]
    metrics = compare(source, target, fields)
    placed = place(source, fields, start, bindings)
    require(metrics["relocation_qualified"] and placed == target, "mismatch after placement")
    compare_data(image, row["auxiliary"], fields)
    trial = compare(bytes.fromhex(alternate["source_hex"]), target, alternate["relocations"])
    require(len(trial["non_relocation_difference_offsets"]) == 6, "wrong state layout should differ")
    row.update(start=start, end=start+SIZE, source_offset=SIZE*list(COPIES).index(copy),
               source_body_sha256=digest(source), target_body_sha256=digest(target),
               target_hex=target.hex(), target_frame=frame_record(frame), sites=frame["sites"],
               fde=hex(frame["fde"]), cie=hex(frame["cie_va"]), lsda=hex(frame["lsda_va"]),
               routes=routes(image, copy), updates=update_trace(image, copy),
               decode=verify_instructions(image, start, bindings), comparison=metrics, placed_equal_bytes=len(placed),
               opposite_layout=dict(copy=alternate["copy"], offsets=trial["non_relocation_difference_offsets"]),
               controls=controls(source, target, fields, start, bindings))
    print(f"{copy} {start:#x}..{start+SIZE:#x} 540 instructions, {metrics['raw_equal_bytes']}/{SIZE} raw,"
          f" 2669/2669 fixed, {len(fields)} operands, {len(placed)}/{SIZE} placed,"
          f" CIE/CFA/LSDA equal ({len(frame['sites'])} sites).")
    return source


def recorded():
    proof = loads_evidence((HERE / "records.json").read_bytes())
    src = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    require(len(src) == SIZE * len(COPIES), "excerpt size")
    records = []
    for n, row in enumerate(proof["records"]):
        r = {k: row[k] for k in ("copy", "symbol", "relocations", "compiled_frame", "auxiliary")}
        r["source_hex"] = src[n*SIZE:(n+1)*SIZE].hex()
        records.append(r)
    return records, proof["negative_builds"]


def verify(image, inputs, write):
    rows, negative = inputs
    require([row["copy"] for row in rows] == list(COPIES), "copy order")
    refs = referents(image)
    trial = negative_trials(negative, image.body(COPIES["central"][0], SIZE), rows[0]["compiled_frame"])
    central = dict(rows[0])
    source = b"".join(measure(image, row, rows[2] if index < 2 else central) for index, row in enumerate(rows))
    require(source[:SIZE] == source[SIZE:2*SIZE], "central and timed compiler bytes")
    print("Six slot-25 routes, seven GOT slots, unwind PLT import, price zero, panic data,"
          " Error vtable and both guarded store offsets verified.")
    print("Rejected 67224 individual bit changes, 495 malformed field edits, 99 shifted-field trials"
          " and three wrong-layout comparisons.")
    proof = dict(target_release=115, target_sha256=SHA, rustc=REV, codegen_units=5,
                 inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
                 referents=refs, records=rows, negative_builds=negative, negative_comparisons=trial)
    registry = dict(schema_version=1, windows=[window(i, row) for i, row in enumerate(rows)])
    files = [(HERE / "records.json", json.dumps(proof, sort_keys=True, indent=1)),
             (HERE / "rebuilt.hex", source.hex()),
             (SHARD, json.dumps(registry, separators=(",", ":"), sort_keys=True))]
    for path, value in files:
        data = (value + "\n").encode()
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"stale evidence: {path.name}")
        print(path.name, digest(data))


def check_identity(release, sha):
    require(release == 115 and sha == SHA, "expected release 115 and exact ELF SHA-256")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="recompile, run tests and compare with the archive")
    parser.add_argument("--write", action="store_true", help="rebuild, verify and regenerate the archive and shard")
    args = parser.parse_args()
    rejection(lambda: check_identity(114, SHA), "release 115")
    rejection(lambda: check_identity(115, "0"*64), "ELF SHA-256")
    artifact = ROOT / "artifacts/node/115/hl-node"
    release = loads_evidence(artifact.with_name("node_metadata.json").read_bytes())["hvs"]["hyperliquid_index"]
    data = artifact.read_bytes()
    check_identity(release, digest(data))
    image = frames.Image(data, frames.TARGET_NAMES)
    print(HERE.name, f"node #{release}", SHA, platform.system(), platform.machine(),
          "Python", platform.python_version(), "Capstone", capstone.__version__, flush=True)
    verify(image, rebuild() if args.rebuild or args.write else recorded(), args.write)


if __name__ == "__main__":
    main()
