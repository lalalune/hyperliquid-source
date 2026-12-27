"""Static #115 argument-origin and fee scope cross-check. No gate changes."""
from collections import deque
import csv
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86

ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

WRITER, ENCODER, READER = 0x3c10000, 0x3bfd020, 0x31b5450
EXPECT = (0x292d890, 0x3c4d570, 0x5616c70)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def decode(image, start, size):
    check(type(start) is int and type(size) is int and size >= 0
          and start in image.fdes and image.fdes[start]["end"] == start+size, "extent")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {i.address:i for i in decoder.disasm(image.body(start, size), start)}
    check(sum(i.size for i in code.values()) == size, "decode")
    return code


def expect(code, pc, text):
    check(pc in code and code[pc].mnemonic+" "+code[pc].op_str == text, text)


def rip(code, pc, reg):
    check(type(pc) is int and pc in code and len(code[pc].operands) == 2, "RIP")
    i = code[pc]
    dst, src = i.operands
    check(i.mnemonic == "lea" and dst.type == x86.X86_OP_REG and i.reg_name(dst.reg) == reg
          and src.type == x86.X86_OP_MEM and src.mem.base == x86.X86_REG_RIP and not src.mem.index
          and src.mem.scale == 1, "RIP")
    return i.address+i.size+src.mem.disp


def text(image, addr, expected):
    off = image._offset(".rodata", addr)
    check(isinstance(expected, bytes) and expected and type(off) is int
          and 0 <= off <= len(image.data)-len(expected)
          and image.data[off:off+len(expected)] == expected, "literal")


def trace(code):
    # State: offset zero of the frame holds the first argument, and RBP
    # holds that argument. Keep a fact at a join only if all incoming
    # ordinary paths have it. Calls preserve RBP under the x86-64 SysV ABI.
    expect(code, WRITER+0xa, "sub rsp, 0x198")
    expect(code, WRITER+0x5e, "mov qword ptr [rsp], rdi")
    for i in code.values():
        if i.address >= WRITER+0x5e:
            break
        check(not any(i.reg_name(r) in ("dil", "di", "edi", "rdi") for r in i.regs_access()[1])
              and i.mnemonic != "call", "incoming receiver")
    todo = deque([(WRITER, False, False)])
    reached = {}
    while todo:
        pc, saved, rbp = todo.popleft()
        check(pc in code, "branch boundary "+hex(pc))
        prev = reached.get(pc)
        if prev is not None:
            saved, rbp = prev[0] and saved, prev[1] and rbp
            if (saved, rbp) == prev:
                continue
        reached[pc] = (saved, rbp)
        i = code[pc]
        if pc == 0x3c11289:
            expect(code, pc, "call 0x63f0a50")
            continue
        if i.mnemonic in ("ret", "ud2"):
            continue
        if pc == WRITER+0x5e:
            saved = True
        elif saved:
            if i.mnemonic != "call" and x86.X86_REG_RSP in i.regs_access()[1]:
                saved = False
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RSP and op.access & capstone.CS_AC_WRITE:
                    check(not op.mem.index and op.mem.disp >= 8, "frame overwrite")
        if any(i.reg_name(r) in ("bpl", "bp", "ebp", "rbp") for r in i.regs_access()[1]):
            rbp = saved and i.mnemonic == "mov" and i.op_str == "rbp, qword ptr [rsp]"
        if i.group(capstone.CS_GRP_JUMP):
            check(i.operands[0].type == x86.X86_OP_IMM, "indirect jump")
            todo.append((i.operands[0].imm, saved, rbp))
        if i.mnemonic != "jmp":
            todo.append((pc+i.size, saved, rbp))
    for pc in (0x3c10c62, 0x3c10c6e, 0x3c10ca0, 0x3c10ca7, 0x3c110ae):
        check(reached.get(pc) == (True, True), "receiver provenance at "+hex(pc))


def review(image):
    writer = decode(image, WRITER, 4750)
    encoder = decode(image, ENCODER, 800)
    reader = decode(image, READER, 17384)
    descriptor = rip(reader, 0x31b5a16, "rdx")
    check(descriptor == 0x6464940 and struct.unpack_from("<Q", image.data,
          image._offset(".data.rel.ro", descriptor)+8)[0] == 41, "derive descriptor")
    text(image, int(image.slots[descriptor], 16), b"struct SpotClearinghouse with 14 elements")
    expect(encoder, 0x3bfd039, "mov rbx, rdi")
    for pc, source, name, width in ((0x3bfd071, 0x31b5901, b"meta", 0x3bfd07b),
                                    (0x3bfd0de, 0x31b69e5, b"user_states", 0x3bfd0e8),
                                    (0x3bfd10c, 0x31b84b7, b"daily_exchange_scaled_and_raw_vlms", 0x3bfd116)):
        text(image, rip(encoder, pc, "rsi"), name)
        text(image, rip(reader, source, "rax"), name)
        expect(encoder, width, "mov edx, "+("4" if len(name) == 4 else hex(len(name))))
    for pc, ins in ((0x3bfd08f, "lea rdi, [rbx + 0x10]"), (0x3bfd0d7, "lea rcx, [rbx + 0x370]"),
                    (0x3bfd105, "lea rcx, [rbx + 0x4d0]")):
        expect(encoder, pc, ins)
    trace(writer)
    for pc, ins in ((0x3c10047, "lea r15, [rdi + 0x10]"),
                    (0x3c10c62, "lea rax, [rbp + 0x370]"), (0x3c10c6e, "lea rax, [rbp + 0x388]"),
                    (0x3c10ca0, "mov rdi, qword ptr [rbp + 0x3a8]"), (0x3c10ca7, "mov rsi, qword ptr [rbp + 0x3b0]"),
                    (0x3c10cb1, "call 0x4717440"), (0x3c10cf2, "call 0x3ee69c0"),
                    (0x3c110ae, "add rbp, 0x4d0"), (0x3c110c0, "mov rsi, rbp"), (0x3c110c7, "call 0x3cd2dd0"),
                    (0x3c10011, "mov qword ptr [rsp + 0x50], rcx"), (0x3c10bbf, "mov rdi, qword ptr [rsp + 0x50]"),
                    (0x3c10bc9, "call 0x3c1ae50")):
        expect(writer, pc, ins)
    for addr in EXPECT:
        code = decode(image, addr, 25)
        text(image, rip(code, addr+11, "rsi"), b"struct UserTokenState")
        expect(code, addr+18, "mov edx, 0x15")
        expect(code, addr+23, "jmp rax")
    return {"first_argument": "SpotClearinghouse", "writer": hex(WRITER),
            "fields": {"meta": 16, "user_states": 880, "daily_exchange_scaled_and_raw_vlms": 1232},
            "expecting": [hex(x) for x in EXPECT]}


def proposed(directory):
    def table(path):
        with path.open(encoding="utf-8") as src:
            return list(csv.DictReader(src, delimiter="\t"))

    source = ITEMS / "RE-001-node115-function-owners/type-owners.tsv"
    spot, = [r for r in table(source) if r["type"] == "SpotClearinghouse"]
    check((spot["owner"], spot["basis"], spot["source"]) ==
          ("component:risk", "file", "l1/src/spot_clearinghouse/spot_clearinghouse.rs"), "spot type")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    risk, = [c for c in components if c["id"] == "risk"]
    check("l1/spot_clearinghouse/*" in risk["patterns"], "component scope")
    pinned = table(ITEMS / "RE-004-node115-agy-fees-identity-closure/pinned_functions.tsv")
    members = {int(r["start"], 16): int(r["bytes"]) for r in pinned}
    check(len(pinned) == len(members) == 488 and sum(members.values()) == 728731, "pinned fee list")
    removed = [r for r in table(directory / "other-owner.tsv") if r["component"] == "fees"]
    check(len(removed) == 25 and [int(r["address"], 16) for r in removed
                                 if r["published_owner"] == "undecided"] == [WRITER], "other owners")
    for row in removed:
        start = int(row["address"], 16)
        check(start in members and members.pop(start) == int(row["bytes"]), "other owner extent")
    incoming = [r for r in table(directory / "missing.tsv") if r["component"] == "fees"]
    check(len(incoming) == 14 and {int(r["address"], 16) for r in incoming
                                 if r["published"] == "none"} == set(EXPECT), "expecting set")
    for row in incoming:
        start = int(row["address"], 16)
        check(start not in members and row["equal_bytes"] == row["bytes"], "incoming row")
        members[start] = int(row["bytes"])
    return {"functions": len(members), "bytes": sum(members.values()), "scope_only": True}


if __name__ == "__main__":
    check(not sys.argv[1:], "usage: check.py")
    result = review(uc.load_target())
    result["target_sha256"] = uc.SHA256
    result["conditional"] = proposed(ITEMS / "RE-001-node115-identity-gate-scopes")
    print(json.dumps(result, indent=2))
