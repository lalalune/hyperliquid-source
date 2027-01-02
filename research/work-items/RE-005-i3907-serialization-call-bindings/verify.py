#!/usr/bin/env python3
"""RE-005 #3907. Bind the last four relocation-only codec windows in the reference registry."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from probes import (BLOCK, GROUP_DROP, HERE, JOIN, OUTER_DROP, PAIR, PARENT, PENDING,  # noqa: E402
                    PREFIX, PREFIX_DROP, ROOT, SNAP, WORK, digest, elf, heartbeat,
                    linked_call, pending, pinned, require)

CLOCK, PEERS = 0x26E2C30, 0x2DD2980
ROOTS = (CLOCK, PREFIX, PEERS, PENDING)
FAMILY = "RE-005-node115-serialization-"
RESUME, FREE, PANIC = 0x63F0A50, 0x64DF4A0, 0x64DF4C0
# The pending value is live across allocation failure. The direct calls
# also appear in the caller's cleanup arms and in the RE-008 ownership graph.
DROP_PATHS = {
    PENDING: [FREE, PARENT, PAIR, PAIR, RESUME, PANIC],
    BLOCK: [FREE, PARENT],
    PARENT: [0x4F33110, FREE, 0x51DDA90, 0x51DDA90, 0x4F34D30, RESUME, PANIC],
    PAIR: [FREE, PARENT, FREE, 0x51DDA90, 0x4F33060, RESUME, PANIC],
}
ROLES = {
    FREE: "_rjem_sdallocx", PANIC: "panic_in_cleanup", RESUME: "_Unwind_Resume",
    PARENT: "cleanup..Parent$", PAIR: "cleanup..Block$C$cleanup..Qc",
    0x4F33110: "cleanup..Timeout$", 0x51DDA90: "dying_next", 0x4F34D30: "Option$LT$cleanup..Qc",
    0x4F33060: "drop_in_place$LT$cleanup..Qc",
}
SLOTS = {FREE: 0x635DE30, PANIC: 0x1680CAB}


def archive():
    """Pinned unplaced sections from the lower/upper builds and the prior joint heartbeat probe."""
    clock = WORK / (FAMILY + "header-clock")
    peers = WORK / (FAMILY + "peer-chain")
    blob = pinned(peers, "bodies.bin", "2d9dd01e2fa67e56c16d487f93a564e4b7a5cffeb6e15bc9d8ef7e5a9b614a27")
    records, bodies = {}, {}
    for folder, sha, starts in [
        (clock, "39c974f3992a0ef0510b6206d2e68a98ba0171255be8079f0e633b1be689bd27",
         [CLOCK, 0x4ECE880, 0x2935AE0, 0x2CD79C0]),
        (peers, "a8df5cb5a6d5956cb0e7c28c9f196b53c029813768ad93090123fda1acfa689f",
         [PEERS, 0x4DE6210, 0x23A3800, 0x515D170]),
        (JOIN, "c94dcf2afaf63d54456b7358561689ca8c667082c7a558dfe85275e193436e70",
         [SNAP, PREFIX, GROUP_DROP, OUTER_DROP, PREFIX_DROP]),
    ]:
        packet = json.loads(pinned(folder, "records.json", sha))
        require(packet["target"]["sha256"] == elf.SHA256, "input target")
        for start in starts:
            r, = [r for r in packet["rows"] if r["start"] == hex(start)]
            if folder == peers:
                body = blob[r["offset"]:r["offset"] + r["size"]]
            else:
                body = bytes.fromhex(r["body" if folder == clock else "source_hex"])
            require(digest(body) == r.get("sha256", r.get("source_sha256")), "source body")
            records[start], bodies[start] = r, body
    return records, bodies


def check_imports(image):
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    for table, slot, kind, name in [(".rela.dyn", 0x64DF508, 6, "memcpy"),
                                    (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")]:
        s = image.secs[table]
        buf = image.data[s["offset"]:s["offset"] + s["size"]]
        info, = [i for a, i, d in struct.iter_unpack("<QQq", buf) if a == slot and d == 0]
        require(info & 0xFFFFFFFF == kind and symbols[info >> 32][0] == name, "dynamic import")
    op, d = struct.unpack_from("<2si", image.data, image._offset(".plt", RESUME))
    require(op == b"\xff\x25" and RESUME + 6 + d == 0x64EE178, "resume PLT")


def instructions(code, start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    result = {}
    for ins in decoder.disasm(code, start):
        if ins.address in result:
            raise ValueError('duplicate instruction address %#x' % ins.address)
        result[ins.address] = ins
    require(sum(i.size for i in result.values()) == len(code), "incomplete disassembly")
    return result


def caller(image):
    """Check the pending layout against a different FDE and its allocation-failure landing pad."""
    va = 0x4FAFFD0
    f = image.frame(va)
    require(f["range"] == 1013 and image.slots[0x64E87A8] == hex(va), "envelope caller")
    code = instructions(image.body(va, f["range"]), va)
    for pc, text in {
        0x4FB0262: "lea r14, [rsp + 0x48]",
        0x4FB0281: "lea rdi, [rsp + 0x708]", 0x4FB0289: "lea rsi, [rsp + 0x3b0]",
        0x4FB0291: "mov edx, 0x1e0", 0x4FB0296: "call r12",
        0x4FB0299: "lea r15, [rsp + 0x590]", 0x4FB02A1: "mov edx, 0x178",
        0x4FB02A6: "mov rdi, r15", 0x4FB02A9: "mov rsi, r14",
        0x4FB02AC: "call r12", 0x4FB02AF: "mov qword ptr [rsp + 0x48], 1",
        0x4FB02B8: "mov qword ptr [rsp + 0x50], 1", 0x4FB02C1: "lea rdi, [rsp + 0x58]",
        0x4FB02C6: "mov edx, 0x358", 0x4FB02CB: "mov rsi, r15",
        0x4FB02CE: "call r12", 0x4FB02D1: "mov edi, 0x368",
        0x4FB02DC: "test rax, rax", 0x4FB02DF: "je 0x4fb0321",
        0x4FB0321: "mov edi, 8", 0x4FB0326: "mov esi, 0x368",
        0x4FB036F: "lea rdi, [rsp + 0x48]", 0x4FB03A4: "lea rdi, [rsp + 0x3b0]",
    }.items():
        require(code[pc].mnemonic + " " + code[pc].op_str == text, f"caller instruction {pc:#x}")
    for pc, slot in [(0x4FB026F, 0x64DF508), (0x4FB02D6, 0x64DF480), (0x4FB032B, 0x64DF490)]:
        ins = code[pc]
        require(ins.address + ins.size + ins.disp == slot and "rip" in ins.op_str, "caller slot")
    require((image.slots[0x64DF480], image.slots[0x64DF490]) == ("0x6355830", "0x141e251"), "allocator")
    sites = [(va + pad, act) for off, n, pad, act in f["sites"] if va + off <= 0x4FB032B < va + off + n]
    require(sites == [(0x4FB036C, 0)], "allocation failure landing pad")
    for pc, dst in [(0x4FB0357, BLOCK), (0x4FB0374, PENDING), (0x4FB03AC, PAIR)]:
        linked_call(image, va, pc + 1 - va, dst)


def archived_frame(image, va, r):
    f = image.frame(va)
    require((hex(f["fde"]), f["range"], f["cie"].hex()) == (r["fde"], r["size"], r["cie"]), "frame")
    require((f["lsda"] or b"").hex() == (r["lsda"] or ""), "exception table")
    require(f["personality"] == ("rust_eh_personality" if r["lsda"] else None), "personality")
    program = f["cfa"][1 + f["cfa"][0]:]
    raw = bytes.fromhex(r["program"])
    if raw == program:
        return "equal"
    require(r["last_in_object"] and raw == program + bytes(4), "CFA padding")
    return "padding"


def place(body, va, fields):
    """S + A - P. Only compiler-emitted, zero-filled 32-bit fields. No target argument."""
    result, end, names = bytearray(body), 0, {}
    for r in fields:
        offset, dst, kind = r["offset"], int(r["destination"], 16), r["type"]
        require(max(end, 2) <= offset <= len(body) - 4 and body[offset:offset+4] == bytes(4), "field or placeholder")
        require(kind in (2, 4, 9) and r["addend"] == -4 and r["width"] == 4, "relocation shape")
        require(names.setdefault(r["symbol"], dst) == dst, "inconsistent local symbol")
        require((kind == 2 and body[offset-2] == 0x8D) or
                (kind == 4 and body[offset-1] in (0xE8, 0xE9)) or
                (kind == 9 and body[offset-2:offset] in (b"\xff\x15", b"\xff\x25", b"\x8b\x05")), "operand")
        struct.pack_into("<i", result, offset, dst + r["addend"] - va - offset)
        end = offset + 4
    return bytes(result)


def check_data(image, va, r):
    at = int(r["destination"], 16)
    if r["type"] == 9:
        image._offset(".got", at)
        require(image.slots[at] == r["resolved"] and int(r["resolved"], 16) in image.fdes, "GOT slot")
    elif "literal" in r or "data" in r:
        data = r.get("data", {})
        if "targets" in data:
            raw = struct.pack("<4i", *(int(pc, 16) - at for pc in data["targets"]))
            code = instructions(image.body(va, image.frame(va)["range"]), va)
            require(all(int(x, 16) in code for x in data["targets"]), "jump table targets")
        else:
            raw = bytes.fromhex(r["literal"] if "literal" in r else data["raw"])
        off = image._offset(".rodata", at)
        require(image.data[off:off+len(raw)] == raw, "literal or table")
    else:
        require(at in image.fdes or (at == RESUME and r["symbol"] == "_Unwind_Resume"), "code destination")


def check_operands(code, va, fields):
    """Independently enumerate all direct rel32 and RIP-relative edges leaving this body."""
    actual = {}
    for pc, ins in instructions(code, va).items():
        if "rip" in ins.op_str:
            at = pc + ins.disp_offset
            dst = pc + ins.size + ins.disp
            kind = 2 if ins.mnemonic == "lea" else 9
        elif ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
            at, dst, kind = pc + ins.imm_offset, ins.operands[0].imm, 4
        else:
            continue
        if not va <= dst < va + len(code):
            actual[at - va] = (kind, dst)
    expected = {r["offset"]: (r["type"], int(r["destination"], 16)) for r in fields}
    require(actual == expected, "external operand coverage")


def compare(image, va, body, fields):
    require(len(body) == image.frame(va)["range"], "not a full FDE")
    result = place(body, va, fields)
    target = image.body(va, len(body))
    require(result == target, f"placed mismatch at {va:#x}")
    check_operands(result, va, fields)
    for r in fields:
        check_data(image, va, r)
    return result


def cleanup_fields(va, obj, sec):
    fields = []
    for (off, (kind, ref, add)), dst in zip(sorted(obj.relocations(sec).items()), DROP_PATHS[va], strict=True):
        role = ROLES[dst]
        require(role in obj.symbol(ref) and kind == (9 if dst in SLOTS else 4), "drop helper")
        r = dict(offset=off, type=kind, width=4, addend=add, symbol=role, destination=hex(dst))
        if dst in SLOTS:
            r["resolved"] = hex(SLOTS[dst])
        fields.append(r)
    return fields


def fresh(image, tmp, cache):
    drops = pending(tmp, cache)
    objects, locations, data, gaps = heartbeat(tmp)
    records, bodies = archive()
    unwind = {}
    for va, (o, i) in (objects | drops).items():
        code = o.section(i)
        unwind[va] = elf.cause(o.frame(i, 0), image.frame(va))
        require(unwind[va] == ("padding" if va in (SNAP, PAIR) else "equal"), "unwind record")
        if va in drops:
            bodies[va] = code
            records[va] = {"relocations": cleanup_fields(va, o, i)}
            continue
        require(bodies[va] == code, "different heartbeat section")
        old = records[va]["relocations"]
        require([(r["offset"], r["type"], r["addend"]) for r in old] ==
                [(pos, k, a) for pos, (k, _, a) in sorted(o.relocations(i).items())], "changed operand map")
        if va == PREFIX:
            require(data == {r["offset"]: bytes.fromhex(r["literal"]) for r in old if "literal" in r},
                    "linked prefix literals")
    return records, bodies, unwind, locations, gaps


def inspect(image, records, bodies, unwind, gaps):
    check_imports(image)
    caller(image)
    for parent, pc, child in [(0x2CDC130, 0x2CDC1FF, CLOCK), (0x2CDC130, 0x2CDC230, 0x2CD79C0),
                              (0x2E466B0, 0x2E467EA, PEERS), (0x232B210, 0x232B276, SNAP),
                              (0x2DFE180, 0x2DFE18E, GROUP_DROP)]:
        linked_call(image, parent, pc + 1 - parent, child)
    for ctor, helper, length in [(0x23A3800, 0x1D0E4D0, 1905), (0x515D170, 0x4CBD730, 1408)]:
        linked_call(image, ctor, 180, helper)
        require(image.frame(helper)["range"] == length, "peer tree helper")
    require(gaps == {161: 351, 432: 564}, "revisit the two split-build helper gaps")
    result, rows, support = bytearray(), [], []
    for va in sorted(records):
        r, body = records[va], bodies[va]
        fields = r["relocations"]
        placed = compare(image, va, body, fields)
        frame = unwind[va] if va in unwind else archived_frame(image, va, r)
        differences = [i for i, (a, b) in enumerate(zip(body, placed)) if a != b]
        if va not in DROP_PATHS:
            require(digest(placed) == r["target_sha256"] and differences == r["raw_difference_offsets"],
                    "recorded comparison")
        row = dict(start=hex(va), size=len(body), unplaced_sha256=digest(body), placed_sha256=digest(placed),
                   raw_equal_bytes=len(body) - len(differences), fields=len(fields), unwind=frame)
        if va not in ROOTS:
            support.append(row)
            continue
        row.update(offset=len(result), source_hex=body.hex(), raw_difference_offsets=differences,
                   placed_equal_bytes=len(placed), relocations=fields)
        rows.append(row)
        result.extend(placed)
    report = dict(target=elf.SHA256, records=rows, support_only=support, placed_sha256=digest(result),
                  split_build_gaps=[dict(field=pos, compiled=n, destination=hex(dst),
                                         target_size=image.frame(dst)["range"])
                                    for pos, n, dst in [(161, gaps[161], 0x2707930), (432, gaps[432], 0x232B4E0)]])
    return bytes(result), (json.dumps(report, indent=2) + "\n").encode()


def rebuild(image, cache):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        records, bodies, unwind, locations, gaps = fresh(image, Path(folder), cache)
        print("linked heartbeat", " ".join(f"{va:#x}->{locations[va]:#x}" for va in sorted(locations)))
        return inspect(image, records, bodies, unwind, gaps)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--twice", action="store_true")
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    image = elf.load_target()
    cache = ROOT / "work/i3907-call-bindings/allocator"
    cache.parent.mkdir(parents=True, exist_ok=True)
    print("Linux x86-64 #115", elf.SHA256)
    placed, report = rebuild(image, cache)
    if args.twice:
        require((placed, report) == rebuild(image, cache), "repeat build differs")
        print("two fresh probe builds agree")
    if args.control:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
            negative = heartbeat(Path(folder), False)
            require((negative[PREFIX], negative[GROUP_DROP]) == (827, 121), "no-iterator control")
            print("without iterator consumer, prefix 827/741 and inner cleanup 121/232")
    for name, content in [("records.json", report), ("placed.bin", placed)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name + " differs")
        print(digest(content), name)
    rec = json.loads(report)
    for r in rec["records"]:
        print(r["start"], "raw", r["raw_equal_bytes"], "fields", r["fields"],
              "placed", r["placed_equal_bytes"], "of", r["size"], "unwind", r["unwind"])
    for gap in rec["split_build_gaps"]:
        print("split-build gap", gap["destination"], gap["compiled"], "vs", gap["target_size"])
    print("placed", len(placed), "bytes in", len(ROOTS), "windows,", len(rec["support_only"]), "support only")


if __name__ == "__main__":
    main()
