#!/usr/bin/env python3
"""RE-010 #3924. Reproduce the recording stream fold without executing the node."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from capstone import x86_const as x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/streamfold"
SIBLING = HERE.parent / "RE-010-node115-stream-action-caller"
ENTRIES = HERE.parent / "RE-010-node115-action-entry-inventory/entries.tsv"
HARNESS = SIBLING / "harness"
SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-streamfold.json"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw
from byte_progress import compare
import traces

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
FOLD, END = 0x5866CB0, 0x58672D6
TIMED, CENTRAL, WRAPPED = 0x5863AB0, 0x27048A0, 0x55F4760
ROUTER = 0x54A2F90
FLAGS = ["--crate-type", "bin", "--edition", "2021", "--emit=obj", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin", "--crate-name", "probe"]
RUST = ["rustc", "+1.95.0"]
FOLD_SYMBOL = re.compile(r"_ZN103_.*into_iter..IntoIter.*\$GT\$4fold17h[0-9a-f]{16}E")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
# The fold's targets are predicted from instructions in other full FDEs.
# Each tuple is an owner VA and a byte offset to a decoded call or RIP load.
WITNESSES = {
    "copy": [(TIMED, 0x57), (CENTRAL, 0x7C)],
    "weight": [(TIMED, 0x290), (WRAPPED, 0x229)],
    "hash": [(TIMED, 0x2CC), (WRAPPED, 0x251)],
    "find": [(TIMED, 0x2FD), (WRAPPED, 0x2A5)],
    "route": [(WRAPPED, 0x35B), (WRAPPED, 0x52C)],
    "record": [(WRAPPED, 0x54C)],
    "convert": [(TIMED, 0x3DE), (CENTRAL, 0x3DE)],
    "entry": [(TIMED, 0x431), (WRAPPED, 0x396)],
    "describe": [(TIMED, 0x4DB)],
    "error_drop": [(TIMED, 0x501), (TIMED, 0x569)],
    "rows_drop": [(TIMED, 0x547), (0x5B2F290, 0x10A)],
    "result_drop": [(WRAPPED, 0x5CB)],
    "cleanup": [(WRAPPED, 0x5D2), (TIMED, 0x570)],
    "action_drop": [(TIMED, 0x581), (0x59D02B0, 0x40)],
    "resume": [(TIMED, 0x59E), (WRAPPED, 0x5EB)],
}
# Offset, ELF kind, role. Every addend is -4 and every operand four bytes wide.
FIELDS = [
    (0x052, 9, "copy"), (0x07F, 9, "copy"), (0x0EC, 9, "copy"), (0x113, 9, "copy"),
    (0x257, 9, "weight"), (0x292, 4, "hash"), (0x2C0, 4, "find"), (0x32B, 4, "route"),
    (0x37F, 4, "route"), (0x3A9, 9, "record"), (0x44F, 9, "convert"), (0x49C, 4, "entry"),
    (0x53E, 4, "describe"), (0x561, 4, "error_drop"), (0x5A7, 4, "rows_drop"),
    (0x5C9, 4, "result_drop"), (0x5D1, 9, "cleanup"), (0x5E1, 4, "error_drop"),
    (0x5E9, 9, "cleanup"), (0x5F9, 4, "action_drop"), (0x60E, 4, "rows_drop"),
    (0x616, 4, "resume"), (0x61C, 9, "cleanup"), (0x622, 9, "cleanup"),
]
TOKENS = {
    "copy": "memcpy", "weight": "weight", "hash": "IndexMap$LT$K$C$V$C$S$GT$4hash17h",
    "find": "RawTable$LT$T$C$A$GT$4find17h", "route": "5probe6router17h", "record": "record",
    "convert": "success_reply", "entry": "Entry$LT$K$C$V$GT$10or_default17h",
    "describe": "5probe8describe17h", "error_drop": "drop_in_place$LT$probe..ActionError$GT$",
    "rows_drop": "drop_in_place$LT$alloc..vec..into_iter..IntoIter$LT$probe..Row$GT$",
    "result_drop": "drop_in_place$LT$core..result..Result$LT$probe..Success$C$probe..ActionError",
    "cleanup": "16panic_in_cleanup", "action_drop": "drop_in_place$LT$probe..Action$GT$",
    "resume": "_Unwind_Resume", "success_drop": "drop_in_place$LT$probe..Success$GT$",
}
# These bodies have prior windows and receive no additional credit.
HELPERS = {
    "result_drop": [(0xA, 4, "error_drop", 0x5630000), (0xF, 4, "success_drop", 0x56374E0)],
    "rows_drop": [(0x41, 4, "action_drop", 0x59520E0), (0x6A, 9, "_rjem_sdallocx", 0x64DF4A0),
                  (0x90, 4, "action_drop", 0x59520E0), (0xB0, 9, "_rjem_sdallocx", 0x64DF4A0),
                  (0xB8, 4, "resume", 0x63F0A50), (0xBE, 9, "cleanup", 0x64DF4C0)],
    "find": [(0xF2, 2, "anon.", 0x649EB20), (0xF8, 9, "panic_const_add_overflow", 0x64DF520),
             (0x115, 2, "anon.", 0x649EB38), (0x11B, 9, "panic_const_add_overflow", 0x64DF520),
             (0x122, 2, "anon.", 0x649E948), (0x12B, 9, "panic_bounds_check", 0x64DF620),
             (0x132, 2, "anon.", 0x649EB08), (0x138, 9, "panic_const_add_overflow", 0x64DF520)],
}


def check(value, reason):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, default=bytes.hex, indent=2) + "\n").encode()


def pinned():
    release = "artifacts/node/115/hl-node"
    info, = [r for r in json.loads((ROOT / "provenance/artifacts.json").read_bytes())["files"]
             if r["path"] == release]
    blob = (ROOT / release).read_bytes()
    check(sha(blob) == info["sha256"] == SHA and len(blob) == info["size"], "node #115 identity")
    check(blob[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", blob, 18)[0] == 62, "ELF64 x86")
    return uw.Image(blob, uw.TARGET_NAMES)


def raw(image, va):
    limit = image.fdes[va]["end"]
    body = image.body(va, limit - va)
    check(len(body) == limit - va, "truncated FDE")
    return body


def decode(body, va):
    ops = {op.address: op for op in MD.disasm(body, va)}
    check(sum(op.size for op in ops.values()) == len(body), f"incomplete decode at {va:#x}")
    return ops


def target(op):
    if op.mnemonic == "call" and op.operands[0].type == x86.X86_OP_IMM:
        return op.operands[0].imm
    check(op.mnemonic in ("mov", "lea", "call", "jmp") and op.operands[-1].type == x86.X86_OP_MEM
          and op.operands[-1].mem.base == x86.X86_REG_RIP, "missing RIP operand")
    return op.address + op.size + op.disp


def identity(image, va):
    body = raw(image, va)
    return dict(start=va, end=va + len(body), file_offset=image._offset(".text", va), sha256=sha(body))


def predict(image):
    evidence, slots, seen = {}, {}, {}
    for role, links in WITNESSES.items():
        refs = []
        for owner, off in links:
            if owner not in seen:
                seen[owner] = decode(raw(image, owner), owner)
            op = seen[owner][owner + off]
            dest = target(op)
            check(slots.setdefault(role, dest) == dest, "inconsistent witness for " + role)
            refs.append(dict(start=owner, callsite=op.address, raw=op.bytes.hex(), target=dest))
        evidence[role] = refs
    check(len(set(slots.values())) == len(slots) and slots["route"] == ROUTER, "role collision")
    incoming = []
    for owner, off, callee in [(0x5B2F290, 0xC5, FOLD), (0x5B30F30, 0xC5, TIMED), (0x231BF90, 0xC8, CENTRAL)]:
        seen[owner] = decode(raw(image, owner), owner)
        op = seen[owner][owner + off]
        check(op.mnemonic == "call" and target(op) == callee, "wrong stream adapter")
        incoming.append(dict(start=owner, pc=op.address, raw=op.bytes.hex(), target=callee))
    return slots, dict(bindings=evidence, incoming=incoming, owners=[identity(image, va) for va in sorted(seen)])


def locations(image, addresses):
    symbols = [s for s, _, _ in image._symtab(".dynsym", ".dynstr")]
    result = {}
    for section in (".rela.dyn", ".rela.plt"):
        sh = image.secs[section]
        for addr, info, add in struct.iter_unpack("<QQq", image.data[sh["offset"]:sh["offset"] + sh["size"]]):
            if addr in addresses:
                check(addr not in result, "duplicate dynamic reference")
                result[addr] = (info & 0xFFFFFFFF, add, symbols[info >> 32])
    check(result.keys() == addresses, "missing dynamic relocation")
    return result


def closure(image, slots):
    resume = slots["resume"]
    ptr = image._offset(".plt", resume)
    jump, = MD.disasm(image.data[ptr:ptr + 6], resume)
    check(jump.mnemonic == "jmp", "resume PLT")
    plt_slot = target(jump)
    person = image.cies[image.fdes[FOLD]["cie"]]["personality_slot"]
    expected = {
        slots["copy"]: (6, 0, "memcpy"), slots["weight"]: (8, 0x36C5A80, ""),
        slots["convert"]: (8, 0x36AEC00, ""), slots["record"]: (8, 0x51FCD30, ""),
        slots["cleanup"]: (8, 0x1680CAB, ""), plt_slot: (7, 0, "_Unwind_Resume"),
        0x64DF4A0: (8, 0x635DE30, ""), 0x64DF520: (8, 0x1681DA0, ""),
        0x64DF620: (8, 0x1680CBF, ""), person: (8, 0x5CAD7B0, ""),
    }
    check(locations(image, set(expected)) == expected, "GOT, PLT or personality mismatch")
    owners = {slots[role] for _, kind, role in FIELDS if kind == 4 and role != "resume"}
    owners |= {va for kind, va, _ in expected.values() if kind == 8}
    owners |= {0x5630000, 0x56374E0} | traces.FOLLOW
    return dict(dynamic=expected, resume_plt=resume, resume_jump=jump.bytes.hex(),
                destinations=[identity(image, va) for va in sorted(owners)])


def dispatch_tables(image):
    result = {}
    for name, owner, lea, table, count in (("recording", ROUTER, 0x7C, 0x92671C, 92),
                                          ("success", 0x36AEC00, 0x12, 0x799DB0, 15)):
        ops = decode(raw(image, owner), owner)
        check(target(ops[owner + lea]) == table, "jump table reference")
        offset = image._offset(".rodata", table)
        entries = [table + d for d in struct.unpack_from(f"<{count}i", image.data, offset)]
        check(all(dest in ops for dest in entries), "jump table instruction boundary")
        if name == "recording":
            with ENTRIES.open() as f:
                rows = [r for r in csv.DictReader(f, delimiter="\t") if r["copy"] == name]
            check([int(r["index"]) for r in rows] == list(range(count)), "wrapper index")
            for dest, row in zip(entries, rows, strict=True):
                pc = dest
                while ops[pc].mnemonic != "call":
                    check(not ops[pc].group(capstone.CS_GRP_JUMP), "branch before router call")
                    pc += ops[pc].size
                wrapper = int(row["wrapper_va"], 16)
                check(target(ops[pc]) == wrapper and len(raw(image, wrapper)) == int(row["wrapper_bytes"]),
                      f"incorrect wrapper for {row['index']}")
        else:
            extra = table + struct.unpack_from("<i", image.data, offset + count * 4)[0]
            check(extra not in ops, "success converter cannot receive error tag")
        result[name] = dict(table=table, entries=entries)
    return result


def placed(body, start, fields):
    result = bytearray(body)
    for f in fields:
        at = f["offset"]
        struct.pack_into("<i", result, at, f["target_va"] + f["addend"] - start - at)
    return bytes(result)


def siblings(image, obj):
    body = bytes.fromhex((SIBLING / "rebuilt.hex").read_text(encoding="utf-8"))
    packet = json.loads((SIBLING / "records.json").read_text(encoding="utf-8"))
    check(packet["target_sha256"] == SHA and packet["source_body_sha256"] == sha(body), "sibling capture")
    check(body == obj["body"] and len(body) == 1455, "sibling compiler text")
    ref = packet["object"]["relocations"]
    check([(f["offset"], f["kind"], f["addend"]) for f in ref] ==
          [(f["offset"], f["kind"], f["addend"]) for f in obj["fields"]], "sibling RELA")
    twin_packet = HERE.parent / "RE-010-node115-callers-and-handler-twins-wave3/records.json"
    twin = json.loads(twin_packet.read_text(encoding="utf-8"))
    rec, = [r for r in twin["records"] if r["start"] == TIMED]
    check(twin["target_sha256"] == SHA and rec["source_body_sha256"] == sha(body), "timed capture")
    output = {}
    for va, dests in ((CENTRAL, packet["destinations"]),
                      (TIMED, [int(r["target"], 16) for r in rec["relocations"]])):
        bound = [dict(r, target_va=dest) for r, dest in zip(ref, dests, strict=True)]
        data = raw(image, va)
        check(placed(body, va, bound) == data, "sibling operand mismatch")
        cause = uw.cause(obj["frame"], image.frame(va))
        check(cause in ("equal", "padding"), "sibling unwind")
        output[hex(va)] = dict(**identity(image, va), source=sha(body), comparison=compare(body, data, bound),
                               unwind=cause, destinations=dests)
    return output


def build_deps():
    compiler = subprocess.check_output([*RUST, "-vV"], text=True)
    check("host: x86_64-unknown-linux-gnu" in compiler and "LLVM version: 22.1.2" in compiler
          and "59807616e1fa2540724bfbac14d7976d7e4a3860" in compiler, "rustc host or revision")
    print(compiler.strip())
    print(subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip())
    target_dir = WORK / "target"
    cargo = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-j1", "-p", "probe"]
    print("in", HARNESS.relative_to(ROOT), "$", *cargo, flush=True)
    subprocess.run(cargo, cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_BUILD_JOBS="1"))
    deps = target_dir / "release/deps"
    args = ["-L", "dependency=" + str(deps)]
    for name in ("indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    return args


def location(obj, idx):
    r, = obj.relocations(idx).items()
    at, (kind, sym, add) = r
    check((at, kind) == (0, 1) and len(obj.section(idx)) == 24, "location pointer")
    _, size, line, col = struct.unpack("<QQII", obj.section(idx))
    _, _, section, offset, _ = obj.syms[sym]
    name = obj.section(section)[offset + add:offset + add + size].decode()
    leaf = next(t for t in ("hashbrown-0.15.2/src/raw/mod.rs", "indexmap-2.10.0/src/map/core.rs")
                if name.endswith(t))
    return dict(path_suffix=leaf, line=line, column=col)


def extract(obj, sym, idx, off, size):
    check(off == 0 and len(obj.section(idx)) == size and obj.section_name(idx) == ".text." + sym,
          "STT_FUNC extent")
    body, ranges = obj.body(idx, off, size)
    fields, paths = [], {}
    for at, (kind, index, addend) in sorted(obj.relocations(idx).items()):
        fields.append(dict(offset=at, width=4, kind=kind, addend=addend, symbol=obj.symbol(index)))
        if kind == 2:
            paths[at] = location(obj, obj.syms[index][2])
    check(tuple((f["offset"], f["width"]) for f in fields) == ranges, "relocation ranges")
    frame = obj.frame(idx, off)
    check(frame and frame["range"] == size, "object FDE extent")
    idx_eh, pos, end, _, _ = obj._sites[idx, off]
    fde_bytes = obj.section(idx_eh)[pos:end]
    lsda_bytes = None
    if frame["lsda"]:
        table, base = obj.place(obj.relocations(idx_eh)[pos + 17])
        check(base == 0 and obj.section_name(table) == ".gcc_except_table." + sym
              and not obj.relocations(table), "raw exception table")
        lsda_bytes = obj.section(table)
        check(lsda_bytes.startswith(frame["lsda"]), "LSDA encoding")
    return dict(symbol=sym, body=body, fields=fields, paths=paths, frame=frame, fde_bytes=fde_bytes,
                lsda_bytes=lsda_bytes)


def compile_one(deps, source, types, detail=False):
    """Build in a fresh directory. No object or code input is provided to rustc."""
    with tempfile.TemporaryDirectory(dir=WORK) as root:
        folder = Path(root)
        (folder / "main.rs").write_text(source, encoding="utf-8")
        (folder / "types.rs").write_text(types, encoding="utf-8")
        subprocess.run([*RUST, *FLAGS, *deps, "main.rs"], cwd=folder, check=True)
        found, sizes = {}, {}
        for path in sorted(folder.glob("probe.probe.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, idx, offset, n in obj.functions():
                name = names[0]
                if FOLD_SYMBOL.fullmatch(name):
                    role = "fold"
                elif detail and (role := next((r for r in HELPERS if TOKENS[r] in name), None)):
                    pass
                else:
                    continue
                check(role not in found and len(names) == 1, "ambiguous compiler function " + role)
                found[role] = extract(obj, name, idx, offset, n)
            if detail:
                for names, _, _, n in obj.functions():
                    for name in names:
                        check(name not in sizes, "duplicate symbol")
                        sizes[name] = n
        check("fold" in found, "no IntoIter fold")
        if detail:
            check(set(found) == set(HELPERS) | {"fold"}, "helper set")
            for role in ("fold", "result_drop"):
                for f in found[role]["fields"]:
                    if f["kind"] == 4 and f["symbol"] != "_Unwind_Resume":
                        f["compiled_callee_length"] = sizes[f["symbol"]]
        return found


def exercise(deps, matrix):
    with tempfile.TemporaryDirectory(dir=WORK) as root:
        folder = Path(root)
        for file in ("main.rs", "types.rs", "fixtures.rs"):
            (folder / file).write_bytes((HERE / file).read_bytes())
        (folder / "traces.tsv").write_text(matrix, encoding="utf-8")
        options = ["--test", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=true",
                   "-Ccodegen-units=1", "--crate-name", "recording_tests"]
        print("$", *RUST, *options, "$DEPS main.rs -o tests")
        subprocess.run([*RUST, *options, *deps, "main.rs", "-o", "tests"], cwd=folder, check=True)
        print("$ ./tests --test-threads=1", flush=True)
        subprocess.run(["./tests", "--test-threads=1"], cwd=folder, check=True)


def bind(body, fields, expected):
    """Check every emitted displacement against its instruction and a precomputed role."""
    ops = decode(body, 0)
    seen, destinations, bound = {}, {}, []
    for f, (pos, kind, role, destination) in zip(fields, expected, strict=True):
        check((f["offset"], f["kind"], f["width"], f["addend"]) == (pos, kind, 4, -4)
              and body[pos:pos + 4] == bytes(4), "bad RELA field")
        name = f["symbol"]
        token = TOKENS.get(role, role)
        if role in ("copy", "convert", "weight", "record", "resume", "_rjem_sdallocx"):
            check(token == name, "unexpected external symbol")
        else:
            check(token in name, "unexpected symbol")
        check(seen.setdefault(name, destination) == destination and
              destinations.setdefault(destination, name) == name, "inconsistent repeated symbol binding")
        i, = [op for op in ops.values() if op.address + op.size == pos + 4]
        if kind == 4:
            check(i.mnemonic in ("jmp", "call") and i.imm_size == 4 and i.address + i.imm_offset == pos
                  and i.operands[0].type == x86.X86_OP_IMM, "branch operand")
        else:
            check(i.disp_size == 4 and i.address + i.disp_offset == pos
                  and i.operands[-1].mem.base == x86.X86_REG_RIP, "RIP-relative operand")
            check((kind == 2 and i.mnemonic == "lea") or (kind == 9 and i.mnemonic in ("call", "jmp", "mov")),
                  "bad data reference")
        bound.append(dict(f, role=role, target_va=destination))
    return bound


def compare_one(image, start, obj, specs):
    body, native = obj["body"], raw(image, start)
    fields = bind(body, obj["fields"], specs)
    check(placed(body, start, fields) == native, f"placement at {start:#x}")
    comparison = compare(body, native, fields)
    check(comparison["relocation_qualified"], "non-operand diff")
    frame = image.frame(start)
    check(uw.cause(obj["frame"], frame) == "equal", f"unwind at {start:#x}")
    if obj["lsda_bytes"]:
        at = image._offset(".gcc_except_table", frame["lsda_va"])
        check(image.data[at:at + len(obj["lsda_bytes"])] == obj["lsda_bytes"], "LSDA or padding")
    return dict(**identity(image, start), source_offset=0, source_body_sha256=sha(body), symbol=obj["symbol"],
                target_body_sha256=sha(native), relocations=fields, comparison=comparison,
                placed_sha256=sha(placed(body, start, fields)), unwind="equal",
                target_unwind=frame, target_fde=image._record_bytes(frame["fde"]),
                target_cie=image._record_bytes(frame["cie_va"]), object_unwind=obj["frame"],
                object_fde=obj["fde_bytes"], object_lsda=obj["lsda_bytes"])


def helper_evidence(image, slots, objects, record):
    helpers = {}
    by_role = {r["role"]: r for r in record["relocations"]}
    for role, spec in HELPERS.items():
        obj = objects[role]
        check(obj["symbol"] == by_role[role]["symbol"], "helper not reached from fold")
        helper = compare_one(image, slots[role], obj, spec)
        helper["unplaced"] = obj["body"]
        if role == "find":
            sites = {}
            names = locations(image, {addr for _, kind, _, addr in spec if kind == 2})
            for at, kind, _, address in spec:
                if kind != 2:
                    continue
                typ, va, sym = names[address]
                check((typ, sym) == (8, ""), "panic location relocation")
                data = image._offset(".data.rel.ro", address)
                size, line, column = struct.unpack_from("<QII", image.data, data + 8)
                base = image._offset(".rodata", va)
                path = image.data[base:base + size]
                source = obj["paths"][at]
                suffix = source["path_suffix"].replace("indexmap-2.10.0/", "indexmap/")
                check(path.endswith(suffix.encode()) and (line, column) == (source["line"], source["column"]),
                      "source location")
                sites[at] = dict(**source, target_suffix=suffix, target_path_sha256=sha(path))
            helper["locations"] = sites
        helpers[role] = helper
    return helpers


def details(image, obj, record):
    body = raw(image, FOLD)
    ops = decode(body, FOLD)
    check(len(body) == END - FOLD and len(ops) == 313, "fold extent")
    check(all(i.operands[0].imm in ops for i in ops.values() if i.group(capstone.CS_GRP_JUMP)),
          "unresolved internal branch")
    calls = [i for i in ops.values() if i.mnemonic == "call"]
    check(len(calls) == 24, "call census")
    regs = {i.address - FOLD: i.op_str for i in ops.values()
            if i.mnemonic == "call" and i.operands[0].type == x86.X86_OP_REG}
    check(regs == {0xA2: "rcx", 0x147: "rbx", 0x16A: "rbx"}, "indirect copy sites")
    # A full comparison of all ELF FDEs with this exact extent, using only compiler RELA fields.
    same_size = sorted(a for a, f in image.fdes.items() if f["end"] - a == len(body))
    hits = [a for a in same_size if compare(obj["body"], raw(image, a), record["relocations"])["relocation_qualified"]]
    check(hits == [FOLD], "other qualified copy")
    frame = image.frame(FOLD)
    check(len(frame["sites"]) == 12 and len(frame["lsda"]) == 81 and len(obj["lsda_bytes"]) == 84
          and frame["filters"] == {1: (-1,)} and frame["personality"] == "rust_eh_personality"
          and not frame["types"], "exception contract")
    landing = {}
    for site, size, dest, action in frame["sites"]:
        check(site + FOLD in ops and (not dest or dest + FOLD in ops), "bad LSDA PC")
        for pc, op in ops.items():
            if op.mnemonic == "call" and site <= pc - FOLD < site + size:
                check(pc - FOLD not in landing, "overlapping LSDA ranges")
                landing[pc - FOLD] = (dest, action)
    # The two panic-in-cleanup abort calls following result/error drop
    # are in gaps between covered ranges. The last two are inside range 12.
    gaps = {i.address - FOLD for i in calls} - set(landing)
    check(gaps == {0x5CF, 0x5E7} and all(target(ops[FOLD + pc]) == 0x64DF4C0 for pc in gaps),
          "unexpected LSDA gap")
    check(landing[0x3A7] == (0x5BD, 0) and landing[0x53D] == (0x5D5, 0)
          and landing[0x37E] == landing[0x32A] == (0x5ED, 0), "cleanup ownership")
    record.update(instructions=len(ops), call_sites={pc - FOLD: op.op_str for pc, op in ops.items()
                  if op.mnemonic == "call"}, landing_pads=landing, lsda_gap_calls=sorted(gaps), fdes=len(image.fdes),
                  equal_extent_fdes=same_size, matches=hits)
    anchors = (0xA, 0x3D, 0xA2, 0xE2, 0x117, 0x11D, 0x137, 0x15A, 0x15E, 0x162, 0x17C,
               0x188, 0x23F, 0x247, 0x25E, 0x268, 0x283, 0x308, 0x32A, 0x32F, 0x362, 0x366,
               0x37E, 0x383, 0x388, 0x38F, 0x394, 0x397, 0x39F, 0x3A7, 0x42D, 0x44D, 0x481,
               0x4AE, 0x4B6, 0x4C4, 0x4C7, 0x4CB, 0x53D, 0x560, 0x569, 0x57D, 0x59E,
               0x5A6, 0x5C8, 0x5E0, 0x5F8, 0x605, 0x60D, 0x615)
    record["anchors"] = {hex(i.address): dict(raw=i.bytes.hex(), instruction=i.mnemonic + " " + i.op_str)
                         for i in (ops[FOLD + k] for k in anchors)}


def controls(image, obj, fields, specs):
    native, source = raw(image, FOLD), obj["body"]
    covered = {j for f in fields for j in range(f["offset"], f["offset"] + 4)}
    linked = placed(source, FOLD, fields)
    for j in range(len(native)):
        damaged = bytearray(native)
        damaged[j] ^= 1
        stats = compare(source, damaged, fields)
        check(stats["relocation_qualified"] == (j in covered) and linked != damaged,
              f"undetected body corruption at {j:#x}")
    for j, field in enumerate(obj["fields"]):
        broken = list(fields)
        broken[j] = dict(broken[j], target_va=broken[j]["target_va"] + 8)
        check(placed(source, FOLD, broken) != native, "wrong binding accepted")
        for key in ("addend", "width", "offset", "kind", "symbol"):
            changed = list(obj["fields"])
            changed[j] = dict(field, **{key: "unrelated" if key == "symbol" else field[key] + 1})
            try:
                bind(source, changed, specs)
            except ValueError:
                pass
            else:
                raise ValueError(f"bad relocation {j} {key} accepted")
    frame = obj["frame"]
    n = 0
    for part in ("cie", "cfa", "lsda"):
        for j in range(len(frame[part])):
            damaged = bytearray(frame[part])
            damaged[j] ^= 1
            check(uw.differences(dict(frame, **{part: damaged}), image.frame(FOLD)) == [part],
                  "unwind control " + part)
            n += 1
    check(uw.differences(dict(frame, personality=None), image.frame(FOLD)) == ["personality"],
          "wrong personality accepted")
    return dict(non_fields=len(native) - len(covered), displacement_bytes=len(covered),
                redirected=len(fields), attributes=5 * len(fields), unwind_bytes=n, wrong_personality=1)


def variants(image, deps, source, types):
    start = source.index("        out.reserve(rows.len());")
    stop = source.index("\n    }\n}", start)
    mapped = source[:start] + "        out.extend(rows.into_iter().map(|row| self.receipt(row)));" + source[stop:]
    trials = {
        "wrong_expiry_code": (source, types.replace("Expired = 0xd0,", "Expired = 0xd1,")),
        "wrong_context": (source.replace("context.tag == 1", "context.tag == 2"), types),
        "expire_equality": (source.replace("t < self.clock.millis()", "t <= self.clock.millis()"), types),
        "map_extend": (mapped, types),
        "pass_result_directly": (source.replace("Ok(success) => success_reply(Ok(success),",
                                                "Ok(_) => success_reply(result,"), types),
    }
    result = {}
    native = raw(image, FOLD)
    for label, (m, t) in trials.items():
        check((m, t) != (source, types), "control edit missing")
        probe = compile_one(deps, m, t)["fold"]
        code = probe["body"]
        ops = decode(code, 0)
        comparison = compare(code, native, probe["fields"]) if len(code) == len(native) else None
        check(comparison is None or not comparison["relocation_qualified"], "false positive " + label)
        diffs = comparison and comparison["non_relocation_difference_offsets"]
        if label == "wrong_expiry_code":
            check(diffs == [0x4D3], "wrong expiry code impact")
        if label == "wrong_context":
            check(diffs == [0x30F], "wrong context impact")
        result[label] = dict(length=len(code), sha256=sha(code), instructions=len(ops),
                             stack_allocation=ops[10].op_str, relocations=len(probe["fields"]),
                             comparison=comparison)
        print("rejected", label, "bytes", len(code), "frame", ops[10].op_str,
              "non_field_diffs", len(diffs) if diffs is not None else "extent differs")
    return result


def shard(record):
    evidence = str((HERE / "records.json").relative_to(ROOT))
    return dict(schema_version=1, windows=[dict(
        id="node115-i3924-action-dispatch-recording-stream-fold-5866cb0",
        label="Recording action stream fold at 0x5866cb0",
        target="node115", component="action-dispatch", start=FOLD, end=END,
        target_body_sha256=record["target_body_sha256"], evidence=evidence,
        boundary_basis="Complete #115 FDE and Rust 1.95.0 STT_FUNC with equal CIE, CFA and LSDA",
        source_kind="first-party clean-room rebuild",
        source=dict(path=str((HERE / "rebuilt.hex").relative_to(ROOT)), encoding="hex",
                    offset=0, length=END - FOLD, body_sha256=record["source_body_sha256"]),
        relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))])


def inputs():
    names = [HERE / name for name in ("main.rs", "types.rs", "fixtures.rs", "verify.py", "traces.py")]
    names += [SIBLING / name for name in ("main.rs", "types.rs", "records.json", "rebuilt.hex")]
    names += [HARNESS / name for name in ("Cargo.toml", "Cargo.lock", "probe/Cargo.toml", "probe/src/lib.rs")]
    names += [ENTRIES, HERE.parent / "RE-010-node115-callers-and-handler-twins-wave3/records.json"]
    return {str(name.relative_to(ROOT)): sha(name.read_bytes()) for name in names}


def same_capture(snapshot, fresh):
    """ELF symbols can carry a path-dependent LLVM suffix. Never strip code bytes."""
    def stable(data):
        return re.sub(rb'\.llvm\.[0-9]+(?=")', b'.llvm.HOST', data)
    return stable(snapshot) == stable(fresh)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate evidence and this one shard")
    parser.add_argument("--staged-shard", action="store_true", help="use work/streamfold copy on isolated host")
    args = parser.parse_args()
    image = pinned()
    print("RE-010 #3924 Linux x86-64 node #115", SHA)
    print("Python", platform.python_version(), "Capstone", capstone.__version__)
    slots, witnesses = predict(image)
    closure_log, tables = closure(image, slots), dispatch_tables(image)
    specs = [(*entry, slots[entry[2]]) for entry in FIELDS]
    WORK.mkdir(parents=True, exist_ok=True)
    deps = build_deps()
    print("$", *RUST, *FLAGS, "$DEPS main.rs")
    source, types = ((HERE / name).read_text(encoding="utf-8") for name in ("main.rs", "types.rs"))
    builds = compile_one(deps, source, types, True)
    check(builds == compile_one(deps, source, types, True), "fresh builds disagree")
    print("two independent recording builds agree on fold, helpers, RELA and unwind")
    original = compile_one(deps, (SIBLING / "main.rs").read_text(encoding="utf-8"), (SIBLING / "types.rs").read_text(encoding="utf-8"))
    twin_log = siblings(image, original["fold"])
    print("sibling fold placed at", *twin_log, "1455/1455 each")
    obj = builds["fold"]
    record = compare_one(image, FOLD, obj, specs)
    details(image, obj, record)
    checks = controls(image, obj, record["relocations"], specs)
    helpers = helper_evidence(image, slots, builds, record)
    stats = record["comparison"]
    check(stats["raw_equal_bytes"] == 1496 and stats["equal_non_relocation_bytes"] == 1478, "metrics")
    print(f"{FOLD:#x}..{END:#x} 313 instructions, 1496/1574 raw, 1478/1478 outside 24 RELA, 1574/1574 placed")
    print("all 15 roles predicted outside the fold, 92 wrappers and 15 success table entries verified")
    print("CIE, personality, CFA, 12 LSDA ranges and 84 exception bytes including padding equal")
    print("rechecked uncredited compiler helpers", *(f"{name}={r['comparison']['bytes']}" for name, r in helpers.items()))
    print("controls", checks)
    negative = variants(image, deps, source, types)
    matrix, paths = traces.generate(image.data)
    print("detached instruction traces", paths)
    exercise(deps, matrix)
    packet = dict(work_item=HERE.name, target_sha256=SHA, base_commit=BASE, component="action-dispatch",
                  compiler="rustc 1.95.0 LLVM 22.1.2", flags=FLAGS, inputs=inputs(), records=[record],
                  external_witnesses=witnesses, closure=closure_log, tables=tables, siblings=twin_log,
                  uncredited_helpers=helpers, mutations=checks, rejected_variants=negative,
                  traces=dict(**paths, sha256=sha(matrix.encode())))
    archive = obj["body"]
    rebuilt = ("\n".join(archive[i:i+64].hex() for i in range(0, len(archive), 64)) + "\n").encode()
    dest = WORK / SHARD.name if args.staged_shard else SHARD
    for path, data in ((HERE / "rebuilt.hex", rebuilt), (HERE / "traces.tsv", matrix.encode()),
                       (HERE / "records.json", encode(packet)), (dest, encode(shard(record)))):
        if args.write:
            path.write_bytes(data)
        saved = path.read_bytes()
        check(same_capture(saved, data) if path.name == "records.json" else saved == data,
              "stale output " + path.name)
    print("verified", HERE.name, SHARD.name)


if __name__ == "__main__":
    main()
