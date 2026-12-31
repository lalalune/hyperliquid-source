#!/usr/bin/env python3
"""RE-010 #3924. Recompile the owned L1 vote handler and compare all three node #115 FDEs."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone as cs
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-l1vote.json"
SOURCE = PACKET / "l1vote.rs"
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
import unwind_compare_115 as unwind  # noqa: E402
import x86_115 as node  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from replay import RELEASE, RESUME, prior, replay  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = ["rustup", "run", "1.95.0", "rustc"]
FLAGS = ["--edition=2021", "--target=x86_64-unknown-linux-gnu", "--crate-type=bin",
         "--crate-name=l1vote", "--emit=obj", "-O", "-Coverflow-checks=yes",
         "-Ccodegen-units=16", "-Clto=thin", "-Cllvm-args=-instcombine-code-sinking=false"]
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


@dataclass(frozen=True)
class Copy:
    name: str
    start: int
    end: int
    wrapper: int
    call: int
    clone: int
    apply: int
    drop: int
    table: int
    drop_table: int
    nested: int
    shift: int = 0


COPIES = (
    Copy("central", 0x2bef7b0, 0x2befe1b, 0x285c300, 0x285c689, 0x2ce2ce0, 0x2913750,
         0x2ca1930, 0x60a520, 0x60b98c, 0x2ca0d90),
    Copy("timed", 0x54cbc70, 0x54cc2db, 0x50a4f80, 0x50a5309, 0x566e8e0, 0x50d3f40,
         0x563cb50, 0x926a9c, 0x92879c, 0x563c200),
    Copy("recording", 0x54cc2e0, 0x54cc94b, 0x50a53b0, 0x50a5739, 0x566e8e0, 0x50d3530,
         0x563cb50, 0x926ad4, 0x92879c, 0x563c200, 0xb70),
)
LOOKUP, TRACK, ALLOC, ERROR, PANIC, MEMCPY = 0x64e4f18, 0x64e79a0, 0x64df480, 0x64df498, 0x64df4c0, 0x64df508
GOT = {LOOKUP: 0x3c3d240, TRACK: 0x3691520, ALLOC: 0x6355830, ERROR: 0x141e264,
       PANIC: 0x1680cab, RELEASE: 0x635de30}
TABLES = [[0x1d5, 0x115, 0x220, 0x13f, 0x18a, 0x12d, 0x115],
          [0x443, 0x37b, 0x484, 0x402, 0x4c5, 0x503, 0x37b]]
DROP_TABLE = [[55, 76, 55, 55, 55, 77]]


def decode(data, start):
    ops = list(DIS.disasm(data, start))
    require(sum(op.size for op in ops) == len(data), f"incomplete decode at {start:#x}")
    return ops


def rip(op):
    for operand in op.operands:
        if operand.type == x86.X86_OP_MEM and operand.mem.base == x86.X86_REG_RIP:
            return op.address + op.size + operand.mem.disp
    return None


def direct(op):
    if op.mnemonic == "call" and op.operands[0].type == x86.X86_OP_IMM:
        return op.operands[0].imm
    return None


def section(image, name):
    s = image.named[name]
    return image.blob[s["offset"]:s["offset"] + s["size"]]


def check_resume(image):
    start = image.offset(RESUME)
    jmp, = decode(image.blob[start:start+6], RESUME)
    slot = rip(jmp)
    require(jmp.mnemonic == "jmp" and slot == 0x64ee178, "resume PLT")
    rows = struct.iter_unpack("<QQq", section(image, ".rela.plt"))
    (info, addend), = [(info, a) for place, info, a in rows if place == slot]
    require(info & 0xffffffff == 7 and addend == 0, "resume JUMP_SLOT")
    index, = struct.unpack_from("<I", section(image, ".dynsym"), (info >> 32)*24)
    require(section(image, ".dynstr")[index:].split(b"\0", 1)[0] == b"_Unwind_Resume",
            "resume symbol")


def check_providers(image, frames):
    check_resume(image)
    (kind, addend, sym), = [(k, a, i) for s, k, a, i in image.relocations() if s == MEMCPY]
    index, = struct.unpack_from("<I", section(image, ".dynsym"), sym * 24)
    name = section(image, ".dynstr")[index:].split(b"\0", 1)[0]
    require((kind, addend, name) == (6, 0, b"memcpy"), "memcpy GLOB_DAT")
    for slot, address in GOT.items():
        require(image.relative()[slot] == address, "unexpected slot")
        image.exact_fde(address)
    # The tracker's normal success edge canonicalizes the reply to a bool.
    start, end = image.exact_fde(GOT[TRACK])
    success = [(op.mnemonic, op.op_str) for op in decode(frames.body(start, end-start), start)
               if 0x3691f51 <= op.address < 0x3691f70]
    require(success == [
        ("call", "0x3f0e460"), ("test", "al, al"), ("je", "0x3691f64"),
        ("mov", "byte ptr [r12 + 0x7c], 1"), ("mov", "al, 1"), ("jmp", "0x3691f66"),
        ("xor", "eax, eax"), ("mov", "byte ptr [r15 + 2], al"),
        ("mov", "word ptr [r15], 0x1a2")], "tracker boolean")
    image.exact_fde(0x3f0e460)
    return dict(tracker=GOT[TRACK], success=0x3691f51, instructions=success)


def anchors(image, frames, c):
    a, b = image.exact_fde(c.wrapper)
    calls = [op.address for op in decode(frames.body(a, b-a), a) if direct(op) == c.start]
    require(b-a == 1071 and calls == [c.call], "matched validatorL1Vote entry edge")
    require(image.exact_fde(c.start) == (c.start, c.end) and c.end - c.start == 1643,
            "private handler FDE")
    require(image.exact_fde(c.drop) == (c.drop, c.drop + 82), "input cleanup FDE")
    return dict(wrapper=c.wrapper, wrapper_end=b, call=c.call, shift=c.shift)


def symbol(obj, idx):
    name, _, sec, _, _ = obj.syms[idx]
    return obj.text(name) or obj.section_name(sec)


def extract(obj, sec, start, size, expected):
    raw, fields = obj.body(sec, start, size)
    require(start == 0 and obj.section_name(sec) == ".text." + expected and obj.section(sec) == raw,
            "entire compiler function section")
    frame = obj.frame(sec, 0)
    require(frame is not None and frame["range"] == size, "compiled FDE")
    rels, tables = [], set()
    for off, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        require(kind in (2, 4, 9) and raw[off:off+4] == bytes(4), "compiler operand")
        rels.append(dict(offset=off, kind=kind, width=4, addend=addend, symbol=symbol(obj, idx)))
        if kind == 2:
            tables.add(obj.syms[idx][2])
    require(fields == tuple((r["offset"], 4) for r in rels), "unrelaxed fields only")
    table, = tables
    cells = []
    for off, (kind, idx, addend) in sorted(obj.relocations(table).items()):
        require(kind == 2 and obj.syms[idx][2] == sec and not obj.syms[idx][3], "table symbol")
        require(off == 4*len(cells), "packed table")
        cells.append(dict(offset=off, kind=kind, width=4, addend=addend, symbol=symbol(obj, idx)))
    require(obj.section(table) == bytes(4*len(cells)), "whole jump table section")
    return raw, rels, frame, cells


def compile_one(recording, control=None):
    args = FLAGS.copy()
    if control == "default_sinking":
        args.pop()
    if recording:
        args += ["--cfg", "recording"]
    with TemporaryDirectory() as tmp:
        source = SOURCE
        if control == "byte_status":
            # A plausible alternative contract can preserve the overall
            # length yet select different blocks in the second clone.
            source = Path(tmp) / "l1vote.rs"
            text = (ROOT/SOURCE).read_text()
            text = text.replace(") -> Result<bool, Error>;", ") -> Result<u8, Error>;")
            source.write_text(text.replace("if accepted {", "if accepted == 1 {"))
        subprocess.run(RUSTC + args + ["--out-dir", tmp, str(source)], cwd=ROOT, check=True)
        matches = {}
        for path in Path(tmp).glob("*.o"):
            data = path.read_bytes()
            if b".text.process\0" not in data:
                continue
            obj = unwind.Object(data)
            for names, sec, start, size in obj.functions():
                if "process" in names:
                    matches["process"] = extract(obj, sec, start, size, "process")
                elif "..Owned$" in names[0] and "4drop17h" in names[0]:
                    matches["drop"] = extract(obj, sec, start, size, names[0])
        return matches["process"], matches["drop"]


def test_rust(tsv, recording, mutant=False):
    args = ["--edition=2021", "--test", "-O", "-Coverflow-checks=yes"]
    if recording:
        args += ["--cfg", "recording"]
    with TemporaryDirectory() as folder:
        tmp = Path(folder)
        source = SOURCE
        if mutant:
            source = tmp / "l1vote.rs"
            text = (ROOT/SOURCE).read_text()
            source.write_text(text.replace("if accepted {", "if !accepted {"))
            (tmp / "cases.rs").write_bytes((HERE / "cases.rs").read_bytes())
        (tmp / "cases.tsv").write_text(tsv)
        binary = tmp / "fixturetest"
        subprocess.run(RUSTC + args + [str(source), "-o", str(binary)], cwd=ROOT, check=True)
        result = subprocess.run([str(binary), "--test-threads=1", "--nocapture"], cwd=tmp,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if mutant:
            require(result.returncode and "D_len0_user" in result.stdout and
                    "test result: FAILED" in result.stdout, "missed inverted acceptance")
            print("Rust negative control rejected inverted acceptance on D_len0_user")
        else:
            if result.returncode:
                raise ValueError(result.stdout)
            print("\n".join(line for line in result.stdout.splitlines()
                            if "Rust differential" in line or "test result:" in line))


def contract(c, dropping):
    if dropping:
        return [(".rodata._ZN55_$LT$l1vote..Owned$", 2, c.drop_table),
                ("_rjem_sdallocx", 9, RELEASE), ("l1vote..Outcome$u20$as$u20$core..ops", 4, c.nested)]
    table = (".rodata.process", 2, c.table)
    memcpy = ("memcpy", 9, MEMCPY)
    clone = ("l1vote..Outcome$u20$as$u20$core..clone", 4, c.clone)
    text = [("_rjem_malloc", 9, ALLOC), memcpy] * 4
    drop = ("l1vote..Owned$u20$as$u20$core..ops", 4, c.drop)
    return ([("lookup", 9, LOOKUP), table, table, memcpy, clone] + text +
            [("track", 9, TRACK), (".rodata.process", 2, c.table + 28), memcpy] + text +
            [clone, ("l1vote5apply17h", 4, c.apply), drop, ("handle_error", 9, ERROR), drop,
             ("_Unwind_Resume", 4, RESUME), ("panic_in_cleanup", 9, PANIC)])


def place(raw, rels, here):
    out = bytearray(raw)
    for r in rels:
        off = r["offset"]
        value = r["symbol_base"] + r["addend"] - (here + off)
        struct.pack_into("<i", out, off, value)
    return bytes(out)


def bind(image, c, target, raw, rels, dropping=False):
    start = c.drop if dropping else c.start
    source = decode(raw, start)
    ops = decode(target, start)
    require([(i.address, i.size) for i in source] == [(i.address, i.size) for i in ops],
            "instruction boundaries")
    fields, branches, indirect = {}, [], []
    starts = {op.address for op in ops}
    for op in ops:
        if op.group(cs.CS_GRP_JUMP):
            if op.operands[0].type == x86.X86_OP_IMM:
                dest = op.operands[0].imm
                if dest in starts:
                    branches.append([op.address-start, op.mnemonic, dest-start])
                else:
                    require(dropping and op.mnemonic == "jmp" and op.imm_size == 4, "outbound jump")
                    fields[op.address-start+op.imm_offset] = (4, dest)
            elif rip(op) is None:
                indirect.append((op.address-start, op.op_str))
        if direct(op) is not None:
            require(op.imm_size == 4, "direct call operand")
            fields[op.address-start+op.imm_offset] = (4, direct(op))
        if rip(op) is not None:
            require(op.disp_size == 4 and op.mnemonic in ("lea", "call", "jmp"), "RIP operand")
            fields[op.address-start+op.disp_offset] = (2 if op.mnemonic == "lea" else 9, rip(op))
    require(indirect == ([(53, "rax")] if dropping else [(181, "rcx"), (275, "rcx"), (889, "rax")]),
            "indirect branches")
    require(sorted(fields) == [r["offset"] for r in rels], "external operand coverage")
    result, bound = [], {}
    for row, (marker, kind, dest) in zip(rels, contract(c, dropping), strict=True):
        name = row["symbol"]
        if marker in ("_Unwind_Resume", "_rjem_sdallocx", "_rjem_malloc", "lookup", "track",
                      ".rodata.process", "memcpy"):
            require(name == marker, "external or table symbol")
        else:
            require(marker in name, "local or runtime symbol")
        require(kind == row["kind"] and fields[row["offset"]] == (kind, dest), "destination")
        require(row["addend"] == (24 if dest == c.table + 28 else -4), "displacement addend")
        base = c.table if dest == c.table + 28 else dest
        require(bound.setdefault(name, base) == base, "same symbol must have same address")
        linked = None
        if kind == 9:
            linked = "memcpy" if dest == MEMCPY else GOT[dest]
        if kind == 4 and dest != RESUME:
            image.exact_fde(dest)
        result.append(dict(row, destination=dest, linked=linked, symbol_base=base))
    require(len(set(bound.values())) == len(bound), "distinct destinations")
    require(place(raw, result, start) == target, "placement must reproduce every byte")
    return result, starts, branches


def jump_tables(image, start, starts, address, cells, offsets):
    size = len(cells)*4
    at = image.offset(address)
    data = image.blob[at:at+size]
    fields = []
    for cell, offset in zip(cells, sum(offsets, []), strict=True):
        pos = cell["offset"]
        table = address + (pos // (4*len(offsets[0]))) * (4*len(offsets[0]))
        dest = table + struct.unpack_from("<i", data, pos)[0]
        require(dest == start + offset and dest in starts, "jump table destination")
        fields.append(dict(cell, symbol_base=start, table=table, destination=dest))
    placed = place(bytes(size), fields, address)
    require(placed == data, "jump table placement")
    for i in range(size):
        changed = bytearray(data)
        changed[i] ^= 1
        cell = fields[i//4]
        dest = cell["table"] + struct.unpack_from("<i", changed, cell["offset"])[0]
        require(dest != cell["destination"] and changed != placed, "undetected table mutation")
    return dict(address=address, target_hex=data.hex(), relocations=fields, mutations=size)


def cleanup(image, frames, c, probe):
    # This existing action-wire match is context only, outside the shard.
    raw, rels, built, cells = probe
    target = frames.body(c.drop, 82)
    fields, starts, _ = bind(image, c, target, raw, rels, dropping=True)
    tables = jump_tables(image, c.drop, starts, c.drop_table, cells, DROP_TABLE)
    metrics = compare(raw, target, fields)
    require(metrics["relocation_qualified"], "drop body comparison")
    return dict(start=c.drop, raw=raw.hex(), target_sha256=digest(target), comparison=metrics,
                relocations=fields, tables=tables,
                frame_differences=unwind.differences(built, frames.frame(c.drop))), starts


def corruptions(raw, target, rels, start, frame):
    # The masked comparison alone would miss mutations in the displacement.
    # A second comparison resolves every operand under the binding contract.
    relocated = place(raw, rels, start)
    require(relocated == target, "all placed bytes")
    fields = {r["offset"] + j for r in rels for j in range(4)}
    for i in range(len(target)):
        mutant = bytearray(target)
        mutant[i] ^= 1
        qualified = compare(raw, mutant, rels)["relocation_qualified"]
        require(qualified == (i in fields) and mutant != relocated, "code corruption")
    for i, rel in enumerate(rels):
        mutant = rels.copy()
        mutant[i] = dict(rel, symbol_base=rel["symbol_base"] + 1)
        require(place(raw, mutant, start) != target, "redirected binding")
    for key in ("cfa", "lsda", "cie"):
        for i in range(len(frame[key])):
            changed = bytearray(frame[key])
            changed[i] ^= 1
            require(unwind.differences(dict(frame, **{key: bytes(changed)}), frame) == [key],
                    "unwind corruption")
    return dict(code_bytes=len(target), displacement_bytes=len(fields), destinations=len(rels),
                frame_bytes=sum(len(frame[k]) for k in ("cfa", "lsda", "cie")))


def window(r, index):
    path = str(PACKET / "records.json")
    return dict(id=f'node115-ad23-l1vote-{r["start"]:x}', target="node115",
                component="action-dispatch", label=f'validatorL1Vote owned handler ({r["name"]})',
                source_kind="Independent unlinked Rust ABI probe, rustc 1.95.0",
                start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                evidence=path,
                boundary_basis="Whole FDE and Rust symbol, arm 21 entry call and both jump tables",
                source=dict(path=str(PACKET / "rebuilt.hex"), encoding="hex", offset=r["source_offset"],
                            length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
                relocations=dict(path=path, pointer=["records", index, "relocations"]))


def negatives(recording, frames):
    c = COPIES[2 if recording else 0]
    controls = {}
    for name in ("default_sinking", "byte_status"):
        (raw, rels, frame, cells), _ = compile_one(recording, name)
        differences = unwind.differences(frame, frames.frame(c.start))
        metrics = None
        if name == "default_sinking":
            require(len(raw) == 1613 and "range" in differences, "default sinking control")
            print("  default sinking rejected", len(raw), "bytes", differences)
        else:
            metrics = compare(raw, frames.body(c.start, c.end-c.start), rels)
            require(not metrics["relocation_qualified"] and "lsda" in differences, "byte status control")
            actual = [r["addend"] - r["offset"] % 28 for r in cells]
            offsets = [i for i, (x, y) in enumerate(zip(actual, sum(TABLES, []), strict=True)) if x != y]
            require(offsets == [7, 9, 10, 11, 12], "byte-status second table")
            print("  byte status rejected", len(raw), "bytes",
                  len(metrics["non_relocation_difference_offsets"]), "nonrelocation differences",
                  differences, "changed table cells", offsets)
        controls[name] = dict(body=raw.hex(), bytes=len(raw), sha256=digest(raw), relocations=rels,
                              table_fields=cells, frame=frame, frame_differences=differences, comparison=metrics)
    return controls


def audit():
    # Verify the reference digest before parsing the image.
    image = node.load_image(expected=TARGET)
    frames = unwind.Image(image.blob, unwind.TARGET_NAMES)
    providers = check_providers(image, frames)
    p = prior()
    require(p.SHA256 == TARGET and p.RELATIVE == {k: v for k, v in GOT.items() if k != RELEASE},
            "prior target and bindings")
    print("RE-010 #3924 node #115", TARGET)
    print("Python", platform.python_version(), "Capstone", cs.__version__)
    version = subprocess.check_output(RUSTC + ["-Vv"], text=True).splitlines()
    require("release: 1.95.0" in version, "compiler release")
    print("\n".join(version))
    print(" ".join(RUSTC + FLAGS), "[--cfg recording] --out-dir <temporary>", SOURCE)
    builds, baseline, rebuilt = {}, {}, b""
    for recording in (False, True):
        probe = compile_one(recording)
        require(probe == compile_one(recording), "independent builds must agree")
        builds[recording] = (len(rebuilt), probe)
        rebuilt += probe[0][0]
        key = "recording" if recording else "ordinary"
        print(key, "repeat build identical")
        baseline[key] = negatives(recording, frames)
    records, cases = [], None
    disassembly = ["copy\tva\tbytes\tinstruction"]
    for c in COPIES:
        context = anchors(image, frames, c)
        offset, ((raw, rels, built, cells), drop) = builds[bool(c.shift)]
        target = frames.body(c.start, c.end-c.start)
        fields, starts, branches = bind(image, c, target, raw, rels)
        metrics = compare(raw, target, fields)
        require(metrics["relocation_qualified"] and not metrics["raw_equal"], "body comparison")
        native = frames.frame(c.start)
        require(not unwind.differences(built, native) and built["sites"] == native["sites"] and
                built["filters"] == native["filters"], "exact unwind record")
        tables = jump_tables(image, c.start, starts, c.table, cells, TABLES)
        context["input_cleanup"], expected_drop = cleanup(image, frames, c, drop)
        require(not context["input_cleanup"]["frame_differences"], "input drop unwind")
        controls = corruptions(raw, target, fields, c.start, built)
        rows, results, seen, drops = replay(image, c, native["sites"], p)
        require(cases is None or rows == cases, "handler observations must agree")
        cases = rows
        require(seen == starts and drops == expected_drop, "full instruction coverage")
        ops = decode(target, c.start)
        require(sum(op.mnemonic == "call" for op in ops) == results["call_instructions"],
                "every call site observed")
        for op in ops:
            text = (op.mnemonic + " " + op.op_str).rstrip()
            disassembly.append(f"{c.name}\t{op.address:#x}\t{op.bytes.hex()}\t{text}")
        record = dict(name=c.name, start=c.start, end=c.end, callers=context, instructions=len(starts),
                      source_offset=offset, source_body_sha256=digest(raw), target_body_sha256=digest(target),
                      comparison=metrics, relocations=fields, local_branches=branches, jump_tables=tables,
                      compiled_frame=built, target_frame=native, controls=controls, replay=results)
        records.append(record)
        print(f"{c.name} {c.start:#x}..{c.end:#x} raw={metrics['raw_equal_bytes']}/{len(target)} "
              f"nonreloc={metrics['equal_non_relocation_bytes']}/{metrics['non_relocation_bytes']} "
              f"bindings={len(fields)} placed={len(target)}/{len(target)} unwind=equal cells={len(cells)}")
        print(f"  reached handler {len(seen)}/{len(starts)} and outer drop {len(drops)}/{len(expected_drop)} "
              f"instructions, cases={results['rows']} faults={len(results['faults'])}")
        print("  rejected mutations", dict(controls, tables=tables["mutations"], semantic=len(results["mutations"])))
    print(" ".join(RUSTC), "--edition=2021 --test -O -Coverflow-checks=yes [--cfg recording]",
          SOURCE, "-o <temporary>/fixturetest")
    print("./fixturetest --test-threads=1 --nocapture")
    for recording in (False, True):
        print("Rust", "recording" if recording else "ordinary")
        test_rust(cases, recording)
        test_rust(cases, recording, mutant=True)
    packet = dict(target_sha256=TARGET, source=str(SOURCE), source_sha256=digest((ROOT/SOURCE).read_bytes()),
                  flags=FLAGS, providers=providers, negative_builds=baseline, records=records)
    shard = dict(schema_version=1, windows=[window(r, i) for i, r in enumerate(records)])
    return packet, rebuilt, cases, shard, disassembly


def encode(value):
    return json.dumps(value, indent=2, default=bytes.hex, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh this packet and its shard")
    parser.add_argument("--shard", type=Path, default=SHARD, help="check a staged copy of the registry shard")
    args = parser.parse_args()
    require(not args.write or args.shard == SHARD, "only write the owned shard")
    packet, rebuilt, cases, shard, disassembly = audit()
    files = {HERE / "records.json": encode(packet), HERE / "rebuilt.hex": rebuilt.hex() + "\n",
             HERE / "instructions.tsv": "\n".join(disassembly) + "\n",
             HERE / "cases.tsv": cases, args.shard: encode(shard)}
    for path, text in files.items():
        if args.write:
            path.write_text(text)
        require(path.read_bytes() == text.encode(), "stale " + path.name)
    print("PASS: authenticated comparison records, compiler bytes, interpreter cases, registry shard")


if __name__ == "__main__":
    main()
