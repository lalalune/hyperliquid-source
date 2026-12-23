"""Static byte provenance on two normal paths. Run from repo root."""
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-004-i3913-b-segments"
CALLER, SUM, LOOKUP, CREATE = 0x5342e30, 0x5ab7f60, 0x4716880, 0x366a620
PEER, EXT = 0x5343700, 0x5ab80d0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


image = Path("artifacts/node/115/hl-node").read_bytes()
check(hashlib.sha256(image).hexdigest() == SHA, "node")
print("node", SHA, "capstone", cs.__version__)
elf = ELFFile(io.BytesIO(image))
text = elf.get_section_by_name(".text")
base, data = text["sh_addr"], text.data()
rela = elf.get_section_by_name(".rela.dyn")
slots = {}
for off, info, addend in struct.iter_unpack("<QQq", rela.data()):
    if info == 8:
        slots[off] = addend

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ends = {r["start"]: r["end"] for r in fde_extents(image)[1] if r["section"] == ".text"}


def body(a):
    return data[a-base:ends[a]-base]


def decode(a, raw):
    ins = list(md.disasm(raw, a))
    check(ins[-1].address + ins[-1].size == ends[a], "decode extent")
    return {i.address: i for i in ins}


for start, end in [(CALLER, 0x53436f6), (CREATE, 0x366ac91), (LOOKUP, 0x471694d),
                   (SUM, 0x5ab80cb), (PEER, 0x534413d), (EXT, 0x5ab823b)]:
    check(ends[start] == end, "FDE")
    print(f"FDE {start:x}..{end:x} {len(body(start))}B", hashlib.sha256(body(start)).hexdigest())

# Reuse the registered Rust object record, including symbol/PLT32 checks.
record = json.loads((PRIOR / "records.json").read_text())["records"][0]
source = bytes.fromhex((PRIOR / "source.hex").read_text())
check(hashlib.sha256(source).hexdigest() == record["source_body_sha256"], "object")
runpy.run_path(str(PRIOR / "verify.py"))["validate"](source, body(SUM), record["relocations"])
diff = [n for n, (x, y) in enumerate(zip(source, body(SUM))) if x != y]
print("sum raw differences", len(diff), "/", len(source), diff)
for r in record["relocations"]:
    n = r["offset"]
    target = SUM+n+4+struct.unpack_from("<i", body(SUM), n)[0]
    print("PLT32 -4", n, r["label"], body(SUM)[n-1:n+4].hex(), hex(target))

hits = [base+m.start() for m in re.finditer(b"\xe8", data)
        if m.start()+5 <= len(data) and
        base+m.start()+5+struct.unpack_from("<i", data, m.start()+1)[0] == SUM]
check(hits == [0x5342fc3, 0x55cf73d, 0x560d0bb, 0x560f1f8], "E8 candidates")
print("text E8 candidates", *map(hex, hits))


def destination(i):
    check(i.mnemonic == "call", "call")
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        return op.imm
    check(op.type == X86_OP_MEM and i.reg_name(op.mem.base) == "rip", "RIP")
    return slots.get(i.address+i.size+op.mem.disp)


peer = decode(PEER, body(PEER))
check([destination(peer[a]) for a in (0x534383b, 0x5343898, 0x5343a40)]
      == [LOOKUP, EXT, CREATE], "peer")
print("peer lookup / extended / admission", *(hex(destination(peer[a])) for a in
                                             (0x534383b, 0x5343898, 0x5343a40)))
gate = decode(CREATE, body(CREATE))
check(gate[0x366a63a].op_str == "r8, 0x989680" and gate[0x366a63a].mnemonic == "cmp"
      and gate[0x366a641].mnemonic == "jae" and gate[0x366a641].operands[0].imm == 0x366a66c
      and destination(gate[0x366a67b]) == LOOKUP, "admission")
for first, stop, expected in [
        (0x366a66c, 0x366a67b, ["mov r12, r9", "mov r14, rdx", "mov r15, rsi",
                                "mov rdi, rsi", "mov rsi, rdx"]),
        (0x366a631, 0x366a63a, ["mov r13, r8", "mov rbp, rcx", "mov rbx, rdi"])]:
    check([i.mnemonic+" "+i.op_str for a, i in gate.items() if first <= a < stop]
          == expected, "admission argument forwarding")
print("admission unsigned >= 10000000 -> 366a66c; lookup 366a67b")

# Distinct per-byte origins. Pointer values use a base name and byte offset.
def origin(name, size):
    return tuple((name, n) for n in range(size))


def ptr(name, off=0):
    return ((name, off),)*8


def walk(code, nonempty):
    regs = dict(rsp=ptr("stack"), rdx=ptr("master"), rcx=ptr("state"),
                rsi=ptr("label"), rdi=ptr("out"))
    mem = {}

    def put(p, value):
        name, off = p[0]
        for n, b in enumerate(value):
            mem[name, off+n] = b

    def get(p, size):
        name, off = p[0]
        return tuple(mem.get((name, off+n)) for n in range(size))

    put(ptr("master"), origin("master-key", 20))
    put(ptr("label", 16), origin("len", 8))
    put(ptr("state", 0x978), (0,)*8)
    tracker = ptr("state", 0x3c58)
    volume = origin("volume", 8)
    pc = CALLER
    branches = []
    flags = None
    for _ in range(170):
        i = code[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands

        def reg(num):
            name = i.reg_name(num)
            return "r"+name[1:] if name.startswith("e") else name

        def address(a):
            check(not a.mem.index, "index")
            name, off = regs[reg(a.mem.base)][0]
            return ptr(name, off+a.mem.disp)

        def read(a):
            if a.type == X86_OP_IMM:
                return tuple(a.imm.to_bytes(a.size, "little"))
            if a.type == X86_OP_REG:
                return regs[reg(a.reg)][:a.size]
            return get(address(a), a.size)

        if op == "push" or (op == "sub" and i.op_str == "rsp, 0x228"):
            continue  # all stack references relative to post-prologue RSP
        if op in ("mov", "movups", "movaps", "movdqa", "movzx", "lea", "xor"):
            dst, src = args
            if op == "xor":
                check(dst.reg == src.reg, "zero idiom")
                val = (0,)*dst.size
            elif op == "lea":
                val = address(src)
            else:
                val = read(src)
            if dst.type == X86_OP_REG:
                regs[reg(dst.reg)] = val + (0,)*max(0, 8-len(val))
            else:
                put(address(dst), val)
        elif op == "cmp":
            flags = read(args[0]) == read(args[1])
        elif op == "test":
            x = read(args[0])
            check(x == read(args[1]), "test")
            flags = not nonempty if x == origin("len", 8) else x == (0,)*len(x)
        elif op in ("je", "jne", "jmp"):
            check(op == "jmp" or flags is not None, "flags")
            if op == "jmp" or flags == (op == "je"):
                pc = args[0].imm
            branches.append(hex(pc))
        elif op == "call":
            dest = destination(i)
            ret = None
            if i.address == 0x5342e9b:
                check(dest == 0x366aca0, "precheck")
                put(regs["rdi"], (0xa2, 1)+origin("candidate", 20))
            elif i.address == 0x5342f67:
                check(dest == LOOKUP and regs["rdi"] == tracker and
                      get(regs["rsi"], 20) == origin("master-key", 20), "lookup")
                ret = ptr("batch")
            elif i.address == 0x5342fc3:
                check(dest == SUM, "compact destination")
                d = get(regs["rdi"], 69)
                check(d[:16] == (1,)+(0,)*7+ptr("batch") and
                      d[16:24] == d[32:40] == (0,)*8 and
                      d[48:] == (1,)+origin("master-key", 20), "descriptor")
                check(regs["rsi"] == (0,)*8 and regs["rdx"] == ptr("state"), "seed/maps")
                ret = volume
            elif i.address == 0x5342fe7:
                check(nonempty and dest == 0x6355830, "allocation")
                ret = ptr("allocated")
            elif i.address == 0x5343002:
                check(nonempty and regs["rdi"] == ptr("allocated") and
                      regs["rdx"] == origin("len", 8), "copy")
            elif i.address == 0x5343162:
                check(dest == CREATE, "admission relocation")
                check(regs["rsi"] == tracker and get(regs["rdx"], 20) ==
                      origin("master-key", 20), "admission identity")
                check(regs.get("r8") == volume, "volume provenance")
                expected = [0x5342ecc, 0x5342f46] + (
                    [0x5342fd8, 0x5342ff6, 0x5343108] if nonempty else [0x5343102])
                check(branches == list(map(hex, expected)), "route")
                return branches
            else:
                raise ValueError("unexpected call")
            for k in list(regs):
                if k not in ("rsp", "rbp", "rbx", "r12", "r13", "r14", "r15"):
                    del regs[k]
            regs["rax"] = ret or (None,)*8
            flags = None
        else:
            raise ValueError((hex(i.address), op))
    raise ValueError("path budget")


code = decode(CALLER, body(CALLER))
for a in (0x5342f67, 0x5342f96, 0x5342fc3, 0x5342fc8, 0x5342fd2, 0x5342fd8,
          0x534300f, 0x5343017, 0x5343162):
    i = code[a]
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for long_path in (False, True):
    print("nonempty", long_path, "successors", *walk(code, long_path), "R8=sum")
print("R_X86_64_RELATIVE 64e6a48", hex(slots[0x64e6a48]))
for addr, reason in [(0x5342fc4, "compact destination"), (0x5342f9a, "descriptor"),
                     (0x5343013, "volume provenance"), (0x5343164, "admission relocation")]:
    bad = bytearray(body(CALLER))
    bad[addr-CALLER] ^= 1
    try:
        walk(decode(CALLER, bad), True)
    except ValueError as exc:
        check(str(exc) == reason, str(exc))
        print("rejected", hex(addr), reason)
    else:
        raise ValueError("accepted corruption")
