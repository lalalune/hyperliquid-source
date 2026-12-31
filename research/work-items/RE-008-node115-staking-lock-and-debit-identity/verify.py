#!/usr/bin/env python3
"""Rebuild locks.rs and debit.rs and compare two complete #115 staking functions.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require, compare, digest = base.require, base.compare, base.digest
PC32, PLT32, GOTPCREL = 2, base.PLT32, base.GOTPCREL
MEMCMP, SDALLOCX, UNWIND = 0x64DFB50, base.SDALLOCX_SLOT, 0x63F0A50
FLAGS = ["--edition=2024", "--crate-type=cdylib", "--crate-name=p", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Clto=thin", "-Csave-temps", "-Clinker=true",
         "-Cllvm-args=-threads=1"]
UNITS = {"locks.rs": 16, "debit.rs": 6}
OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15", b"\x48\x8b\x2d"]}

# name -> source, symbol fragment, start, end, [(offset, kind, symbol, destination, role)]
FUNCTIONS = {
    "extend_locks": ("locks.rs", "7staking6extend", 0x4221CA0, 0x4221F3C, [
        (0x43, GOTPCREL, "memcmp", MEMCMP, "memcmp"),
        (0xF2, PLT32, "binary_search_by", 0x4551930, "ring search, users"),
        (0x208, PLT32, "RowsMut", 0x4505A10, "mutable row iterator, first step"),
        (0x240, PLT32, "RowsMut", 0x4505A10, "mutable row iterator, later steps")]),
    "debit_withdrawals": ("debit.rs", "from_iter_in_place", 0x3D5DFB0, 0x3D5E1F8, [
        (0xE5, GOTPCREL, "memcmp", MEMCMP, "memcmp"),
        (0x169, PLT32, "binary_search_by", 0x4556850, "ring search, accounts"),
        (0x23C, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "release the row buffer"),
        (0x244, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding")]),
}
# Callees compiled in the same build: relocation in the caller -> size of the node's function.
CALLEES = {("extend_locks", 0xF2): 455, ("extend_locks", 0x208): 581,
           ("debit_withdrawals", 0x169): 509}
SOURCE_CONTROLS = [("extend_locks", a, b) for a, b in [
    (".max(until)", ".min(until)"),
    ("let it = rows.values_mut();\n            it.for_each(", "rows.values_mut().for_each("),
    ("pub(crate) wei: u64,\n        pub(crate) locked_until", "pub(crate) wei: u128,\n        pub(crate) locked_until"),
]] + [("debit_withdrawals", a, b) for a, b in [
    ("checked_sub(row.wei.0)?", "checked_add(row.wei.0)?"),
    ("pub other: [u64; 2]", "pub other: [u64; 3]"),
    ("pub wei: Wei,\n        pub user: Address", "pub wei: Wei,\n        pub extra: u64,\n        pub user: Address"),
]]


def objects(name, source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, f"-Ccodegen-units={UNITS[name]}", "probe.rs",
                        "-o", "lib.so"], cwd=folder, check=True, capture_output=True, text=True)
        return [base.Object(p.read_bytes()) for p in sorted(folder.glob("lib.p.*.rcgu.o"))]


def frame(o, symbol):
    """CIE, FDE and LSDA of a compiled function. Relocated fields stay zero."""
    index = next(s[2] for s in o.symbols if s[0] == symbol and s[1] == 2 and s[2])
    eh = o.names.index(".eh_frame")
    data = o.body(o.heads[eh])
    rela = next(h for h in o.heads if h[1] == 4 and h[7] == eh)
    at = next(at for at, info, add in struct.iter_unpack("<QQq", o.body(rela))
              if o.symbols[info >> 32][2] == index and not add)
    fde = record(data, at - 8)
    cie = record(data, at - 4 - struct.unpack_from("<I", fde, 4)[0])
    table = ".gcc_except_table." + symbol
    return cie, fde, o.body(o.heads[o.names.index(table)]) if table in o.names else b""


def record(data, at):
    return data[at:at + 4 + struct.unpack_from("<I", data, at)[0]]


def built(name):
    """Functions, frames and direct callee bodies of one source file."""
    source = (HERE / name).read_text() if isinstance(name, str) else name[1]
    name = name if isinstance(name, str) else name[0]
    result = {}
    group = objects(name, source)
    for key, (path, fragment, *_rest) in FUNCTIONS.items():
        if path != name:
            continue
        hits = [(o, s[0]) for o in group for s in o.symbols if s[1] == 2 and s[2] and fragment in s[0]]
        require(len(hits) == 1, f"one definition of {key}")
        o, symbol = hits[0]
        code, relocations = o.function(symbol)
        callees = {}
        for at, _, _, callee in relocations:
            if (key, at) in CALLEES:
                bodies = {h[0]: h[1] for h in (x.function(callee) for x in group) if h}
                require(len(bodies) == 1, "one callee body")
                callees[at] = next(iter(bodies.items()))
        result[key] = code, relocations, frame(o, symbol), callees
    return result


def build_all():
    with ThreadPoolExecutor(2) as pool:
        parts = list(pool.map(built, UNITS))
    return {k: v for part in parts for k, v in part.items()}


def bindings(name, target, relocations):
    _, _, start, _, plan = FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation {at:#x}")
        require(any(target[at - len(o):at] == o for o in OPCODES[kind]), f"{name} opcode {at:#x}")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination {at:#x}")


def node_frame(node, start):
    header = next(s for s in node.sections if s["name"] == ".eh_frame_hdr")["address"]
    count, = struct.unpack("<I", node.read(header + 8, 4))
    at = next(header + f for r, f in struct.iter_unpack("<ii", node.read(header + 12, 8 * count))
              if header + r == start)
    fde = record(node.read(at, 256), 0)
    require(at + 8 + struct.unpack_from("<i", fde, 8)[0] == start, "FDE start")
    cie = record(node.read(at + 4 - struct.unpack_from("<I", fde, 4)[0], 64), 0)
    return at, cie, fde


def check_frame(node, name, compiled):
    """Same CIE, CFI instructions and exception table, apart from pointers and nop padding."""
    _, _, start, end, _ = FUNCTIONS[name]
    cie, fde, lsda = compiled
    at, want_cie, want = node_frame(node, start)
    require(struct.unpack_from("<I", fde, 12)[0] == struct.unpack_from("<I", want, 12)[0] == end - start, "range")
    skip = 21 if lsda else 17
    require(fde[16] == want[16] == skip - 17, "augmentation length")
    a, b = fde[skip:], want[skip:]
    require(a.rstrip(b"\0") == b.rstrip(b"\0"), f"{name} CFI")
    if lsda:
        require(cie[4:19] + cie[23:] == want_cie[4:19] + want_cie[23:], f"{name} CIE")
        address = at + 17 + struct.unpack_from("<i", want, 17)[0]
        require(node.read(address, len(lsda)) == lsda, f"{name} LSDA")
    else:
        require(cie[4:] == want_cie[4:], f"{name} CIE")
    return dict(cfi=b.rstrip(b"\0").hex(), lsda=lsda.hex())


def masks(relocations):
    return [dict(offset=at, width=4, kind=kind, addend=addend) for at, kind, addend, _ in relocations]


def evaluate(node, found):
    records, bodies = [], b""
    extents = node.fdes({f[2] for f in FUNCTIONS.values()})
    for name, (path, _, start, end, plan) in FUNCTIONS.items():
        code, relocations, unwind, callees = found[name]
        target = node.read(start, end - start)
        require(extents[start] == len(code) == end - start, f"{name} extent {len(code)}")
        bindings(name, target, relocations)
        result = compare(code, target, masks(relocations))
        require(result["relocation_qualified"], f"{name} differs")
        linked = []
        for at, (body, fields) in callees.items():
            address = next(p[3] for p in plan if p[0] == at)
            size = CALLEES[name, at]
            require(node.fdes({address})[address] == len(body) == size, "callee extent")
            check = compare(body, node.read(address, size), masks(fields))
            require(check["relocation_qualified"], f"callee {address:#x}")
            linked.append(dict(address=hex(address), bytes=size, body_sha256=digest(body),
                               outside_relocations=check["equal_non_relocation_bytes"]))
        records.append(dict(
            name=name, source=path, start=start, end=end, source_offset=len(bodies),
            source_body_sha256=digest(code), target_body_sha256=digest(target),
            relocations=masks(relocations),
            bindings=[dict(offset=o, target=hex(a), role=r) for o, _, _, a, r in plan],
            unwind=check_frame(node, name, unwind), callees=linked, comparison=result))
        bodies += code
    return records, bodies


def byte_controls(node, records, bodies):
    changed = moved = 0
    for row in records:
        target = node.read(row["start"], row["end"] - row["start"])
        code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        for at in sorted(set(range(len(code))) - masked):
            bad = bytearray(code)
            bad[at] ^= 1
            require(not compare(bytes(bad), target, row["relocations"])["relocation_qualified"], "byte control")
            changed += 1
        plan = [(o, k, -4, f) for o, k, f, _, _ in FUNCTIONS[row["name"]][4]]
        bindings(row["name"], target, plan)
        for at, *_ in plan:
            bad = bytearray(target)
            bad[at] ^= 1
            require(base.rejected(lambda: bindings(row["name"], bytes(bad), plan)), "destination control")
            moved += 1
    return changed, moved


def source_control(node, control):
    name, before, after = control
    path, _, start, end, _ = FUNCTIONS[name]
    source = (HERE / path).read_text()
    require(source.count(before) == 1, f"control anchor {before!r}")
    code, relocations, *_ = built((path, source.replace(before, after)))[name]
    same = len(code) == end - start and compare(
        code, node.read(start, end - start), masks(relocations))["relocation_qualified"]
    require(not same, f"source control survived: {after!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = base.Node()
    require(node.relative(SDALLOCX) == base.SDALLOCX, "sdallocx slot")
    records_path, bodies_path = HERE / "records.json", HERE / "bodies.bin"
    if not args.static:
        first, second = build_all(), build_all()
        require(first == second, "two builds differ")
        records, bodies = evaluate(node, first)
        if args.write:
            bodies_path.write_bytes(bodies)
            records_path.write_text(json.dumps(dict(
                schema_version=1, target_sha256=base.TARGET, flags=FLAGS, codegen_units=UNITS,
                rustc="1.95.0", records=records), indent=1, sort_keys=True) + "\n")
    saved, bodies = json.loads(records_path.read_text()), bodies_path.read_bytes()
    require(saved["target_sha256"] == base.TARGET, "record target")
    if not args.static:
        require(saved["records"] == records, "committed records differ from this rebuild")
    for row in saved["records"]:
        target = node.read(row["start"], row["end"] - row["start"])
        code = bodies[row["source_offset"]:row["source_offset"] + len(target)]
        require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"], "digest")
        c = compare(code, target, row["relocations"])
        require(c == row["comparison"] and c["relocation_qualified"], "stored comparison")
        print(f"{row['name']}: {row['start']:#x}..{row['end']:#x} {c['bytes']} bytes, {c['raw_equal_bytes']} raw equal, "
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside {len(row['relocations'])} relocations, "
              f"LSDA {len(row['unwind']['lsda']) // 2} bytes, {len(row['callees'])} callees")
    changed, moved = byte_controls(node, saved["records"], bodies)
    print(f"controls rejected: {changed} byte changes, {moved} destinations", end="")
    if not args.static:
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda c: source_control(node, c), SOURCE_CONTROLS))
        print(f", {len(SOURCE_CONTROLS)} source edits", end="")
    print()


if __name__ == "__main__":
    main()
