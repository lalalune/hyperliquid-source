"""MIT. RE-002 #11388. Static return path differential."""
import runpy
from pathlib import Path
from capstone import CS_OP_IMM, CS_OP_REG, CS_OP_MEM

assert __debug__
here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / "poll-owner-transfer/replay.py"))
code, p = base["code"], base["p"]
tag = 1 << 63
entries = (0x2a20941, 0x2a20a54, 0x2a2047d)
for lo, hi in [(0x2a2047d, 0x2a204a1), (0x2a20872, 0x2a2088f),
               (0x2a2093b, 0x2a20990), (0x2a20a54, 0x2a20b0d)]:
    p["show"](code, lo, hi)
for a, expected in [(0x2a20872, "movabs rbx, 0x8000000000000000"),
                    (0x2a2087c, "cmp r15, rbx"), (0x2a20889, "jne 0x2a20990"),
                    (0x2a1fd37, "mov qword ptr [rsp + 0x1d8], rdi"),
                    (0x2a1fd54, "mov qword ptr [rsp + 8], rsi")]:
    p["check"](code, a, expected)
cfg = base["cfg"]
cfg["single_chain"](0x2a20872, 0x2a20941, cfg["pred"])
for a, i in code.items():
    if 0x2a2087c <= a < 0x2a20941:
        assert not {"rbx", "ebx", "bx", "bl", "bh"}.intersection(map(i.reg_name, i.regs_access()[1]))
assert cfg["pred"][0x2a20af5] == {0x2a2049c, 0x2a20af3}
assert cfg["pred"][0x2a20a60] == {0x2a2095f, 0x2a2096c, 0x2a20975, 0x2a2098b, 0x2a20a59}
slot, = [r for r in p["elf"].get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_offset"] == 0x64df4a0]
print(slot.entry)
assert (slot["r_info"], slot["r_addend"]) == (8, 0x635de30)


def walk(body, pc, flag, count, visited):
    # Synthetic disjoint stack, frame, result regions. Only model data moves.
    mem = bytearray(3072)
    mem[512:640] = bytes(range(128))
    mem[2048:2176] = b"\xff"*128
    mem[1776:1779] = bytes([0, flag, 77])
    for offset, n in [(8, 1024), (472, 2048), (1040, count), (1048, 12345)]:
        mem[offset:offset+8] = n.to_bytes(8, "little")
    regs = {"rsp": 0, "rbx": tag}
    event = ""
    while pc != 0x2a20afb:
        visited.add(pc)
        i = body[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands

        def addr(o):
            assert o.type == CS_OP_MEM and not o.mem.index
            return regs[i.reg_name(o.mem.base)] + o.mem.disp

        def read(o):
            if o.type == CS_OP_IMM:
                return o.imm % (2*tag)
            if o.type == CS_OP_REG:
                return regs[i.reg_name(o.reg)]
            at = addr(o)
            return int.from_bytes(mem[at:at+o.size], "little")

        if op in ("jmp", "je", "jne"):
            if op == "jmp" or (op == "je") == equal:
                pc = read(args[0])
        elif op == "call":
            assert pc+i.disp == 0x64df4a0 and not event
            event = " %d %d %d" % (regs["rdi"], regs["rsi"], regs["edx"])
        elif op in ("cmp", "test"):
            a, b = map(read, args)
            equal = a == b if op == "cmp" else (a & b) == 0
        else:
            dst = args[0]
            if op in ("mov", "movabs", "movups", "movupd"):
                value = read(args[1])
            elif op == "inc":
                value = read(dst)+1
            elif op == "shl":
                value = read(dst) << read(args[1])
            else:
                assert op == "xor" and i.op_str == "edx, edx"
                value = 0
            value %= 1 << (8*dst.size)
            if dst.type == CS_OP_REG:
                regs[i.reg_name(dst.reg)] = value
            else:
                at = addr(dst)
                mem[at:at+dst.size] = value.to_bytes(dst.size, "little")
    return (mem[1776:1779]+mem[2048:2176]).hex()+event


rows = base["build"](here / "finish.rs")
cases = [(entry, f, c) for entry in entries for f in range(256)
         for c in (0, 1, tag-1, tag, tag+1, tag*2-1, tag//4)]
visited = set()
for case, row in zip(cases, rows, strict=True):
    assert walk(code, *case, visited) == row, case
    if " " in row:
        print("release", case, row.split()[1:])
print("matched", len(rows), "visited", len(visited))
for a, idx, byte in [(0x2a20958, -1, 2), (0x2a2096c, 1, 0x85),
                     (0x2a2097f, -1, 4), (0x2a20ae0, -1, 0x20), (0x2a20495, -1, 1)]:
    changed = base["mutate"](a, idx, byte)
    witness = next(case for case, row in zip(cases, rows) if walk(changed, *case, set()) != row)
    print("rejected", hex(a), idx, byte, witness)
