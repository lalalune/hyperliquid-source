"""Static operand/CFG replay. Only independently built Rust is executed."""
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src/node115-fee-active-scaling"
OUT = ROOT / "work/fees04-target"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MASK = 2**64 - 1
HOOKS = {
    0x3c1af76: "ProtocolAdd", 0x3c1b056: "RebateSubtract",
    0x3c1b070: "ProtocolSubtract", 0x3c1b08f: "NetAdd",
    0x3c1b335: "PaidAdd", 0x3c1b35c: "CreditAdd",
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with open(ROOT / "artifacts/node/115/hl-node", "rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert digest == SHA
    print("RE-004 #3913 node115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
    stream.seek(0)
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame").data()
    base = elf.get_section_by_name(".eh_frame")["sh_addr"]
    text = elf.get_section_by_name(".text")
    for fde, start, end in [(0x1243204, 0x3c10000, 0x3c1128e),
                            (0xe513fc, 0x3c1ae50, 0x3c1b378),
                            (0xe72cf8, 0x3f14bc0, 0x3f14cc9)]:
        _, back, delta, size = struct.unpack_from("<IIiI", eh, fde-base)
        cie = fde+4-back-base
        aug = eh[cie+8:cie+14].split(b"\0")[0]
        assert eh[cie+{b"\x01zR": 16, b"\x01zPLR": 24}[aug]] == 0x1b
        assert fde+8+delta == start and start+size == end
        stream.seek(text["sh_offset"]+start-text["sh_addr"])
        body = stream.read(size)
        decoded = list(md.disasm(body, start))
        assert sum(i.size for i in decoded) == size
        print("FDE", hex(fde), hex(start), hex(end), hashlib.sha256(body).hexdigest())
        code.update((i.address, i) for i in decoded)

for pc, target in [(0x3c10bc9, 0x3c1ae50), (0x3c1ae85, 0x4717440),
                   (0x3c1af32, 0x3cd7aa0), (0x3c1af3a, 0x3f14bc0),
                   (0x3c1b003, 0x4717440), (0x3c1b0fb, 0x3cd7aa0),
                   (0x3c1b103, 0x3f14bc0)]:
    i = code[pc]
    assert i.mnemonic == "call" and i.operands[0].imm == target
for pc in [0x3c1095f, 0x3c10966, 0x3c10991, 0x3c10aa0, 0x3c10b2f, 0x3c10b37,
           0x3c10b47, 0x3c10ba7, 0x3c10bb7, 0x3c10bc4, 0x3c10bc9,
           0x3c1ae61, 0x3c1ae64, 0x3c1ae67, 0x3c1ae6a, 0x3c1ae85, 0x3c1af2a,
           0x3c1af2f, 0x3c1af32, 0x3c1af3a, 0x3c1af52, 0x3c1af56, 0x3c1afc4,
           0x3c1afc8, 0x3c1afde, 0x3c1b000, 0x3c1b003,
           0x3c1b0c1, 0x3c1b0f8, 0x3c1b0fb, 0x3c1b103, 0x3c1b11d,
           0x3f14bf0, 0x3f14bf8, 0x3f14bfd, 0x3f14c3b, 0x3f14c3f, 0x3f14c8f, 0x3f14c96]:
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

visited = set()
edges = set()


def replay(case):
    kind, amount, gross, rebate, protocol, credit, paid, net, pool, other, dest, stop = case
    if dest not in (0, 1):
        raise ValueError("dest must select payer or recipient")
    payer, recipient, arg = 0x100, 0x200, 0x300
    cells = [11, credit, 13, paid, net, pool, 21, other, 23, 24, 25, 26]
    slots = [base+8*j for base in (payer, recipient) for j in range(6)]
    mem = dict(zip(slots, cells))
    mem.update({arg: kind & 1, arg+8: amount, arg+96: gross, arg+104: rebate, arg+112: protocol})
    regs = dict(rax=payer, r15=arg, rsp=0x400)
    events = ["L0"]
    pc = 0x3c1af3f
    carry = equal = None
    for _ in range(120):
        if len(events) == stop or pc in (0x3c1af5c, 0x3c1b121):
            return " ".join([",".join(events), str(len(events) != stop).lower(),
                             *(str(mem[a]) for a in slots)])
        if pc == 0x3c1afe2:
            assert regs["rbp"] == arg+16
            events.append(f"L{dest}")
            regs["rax"] = (payer, recipient)[dest]
            pc = 0x3c1b108
            continue
        visited.add(pc)
        ins = code[pc]
        op = ins.mnemonic
        args = ins.operands
        nxt = pc+ins.size

        def location(a):
            if a.type == X86_OP_REG:
                return regs, {"ebx": "rbx", "edi": "rdi"}.get(ins.reg_name(a.reg), ins.reg_name(a.reg))
            assert a.type == X86_OP_MEM and not a.mem.index
            return mem, regs[ins.reg_name(a.mem.base)] + a.mem.disp

        def read(a):
            if a.type == X86_OP_IMM:
                return a.imm & MASK
            bank, key = location(a)
            return bank[key] & ((1 << (8*a.size))-1)

        if op in ("je", "jne", "jb", "jae", "jmp"):
            take = {"je": equal, "jne": not equal, "jb": carry, "jae": not carry, "jmp": True}[op]
            edges.add((pc, take))
            if take:
                nxt = read(args[0])
        elif op == "call":
            assert nxt+args[0].mem.disp == 0x64e4ea8
            events.append(HOOKS[pc])
        elif op == "lea":
            if ins.reg_name(args[1].mem.base) != "rip":
                regs[ins.reg_name(args[0].reg)] = location(args[1])[1]
        elif op == "cmp":
            equal = read(args[0]) == read(args[1])
        else:
            bank, key = location(args[0])
            if op == "xor":
                assert args[0].reg == args[1].reg
                bank[key] = 0
            elif op in ("add", "sub"):
                value = read(args[0]) + (1 if op == "add" else -1)*read(args[1])
                carry = not 0 <= value <= MASK
                bank[key] = value & MASK
            elif op == "mov" or op == "cmovae" and not carry:
                bank[key] = read(args[1])
            else:
                assert op == "cmovae" and carry
        pc = nxt
    raise AssertionError(hex(pc))


cases = [(kind, *amounts, *initial, dest, stop)
         for kind, amounts, initial, dest, stop in itertools.product(
             [0, 1, 3], [(0, 0, 0, 0), (1, 7, 2, 3), (3, 1, 2, 1), (3, 1, 2, 0),
                         (MASK, MASK, 0, 0), (2, 3, 2, 2), (1, 1, 0, MASK)],
             [(i,)*5 for i in (0, MASK-3, MASK-1, MASK)] +
             [(7, 11, 13, 17, MASK), (MASK, MASK, 2, 0, 5)], [0, 1], range(8))]
expected = list(map(replay, cases))
assert set(HOOKS) <= visited
print("arithmetic instructions", len(visited), "branch outcomes", len(edges))
print("edges", " ".join(f"{pc:x}={int(take)}" for pc, take in sorted(edges)))
for case, result in zip(cases, expected):
    if case[:5] == (1, 1, 7, 2, 3) and case[5] == 7 and case[-2] == 1 and case[-1] <= 3:
        print(case, result)
print("events", sorted(set(row.split()[0] for row in expected), key=lambda x: (-len(x), x))[:3])
inputs = "".join(" ".join(map(str, case))+"\n" for case in cases)
print("input/expected SHA256", hashlib.sha256(inputs.encode()).hexdigest(),
      hashlib.sha256(("\n".join(expected)+"\n").encode()).hexdigest())
for profile in ["debug", "release"]:
    cmd = ["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked", "--manifest-path",
           str(SRC/"Cargo.toml"), "--target-dir", str(OUT), "--example", "primary_trace"]
    if profile == "release":
        cmd.append("--release")
    subprocess.run(cmd, check=True)
    actual = subprocess.check_output([OUT/profile/"examples/primary_trace"], input=inputs, text=True).splitlines()
    assert len(actual) == len(expected)
    for case, left, right in zip(cases, actual, expected):
        assert left == right, (case, left, right)
    print(profile, len(actual), "matches, 0 mismatches")
pc = 0x3c1afde
original = code[pc]
assert original.bytes[-1] == 0x18
code[pc] = next(md.disasm(bytes(original.bytes[:-1])+b"\x20", pc))
bad = [n for n, case in enumerate(cases) if replay(case) != expected[n]]
assert bad
print("corrupt paid store +0x18 -> +0x20 mismatches", len(bad))
print("case", cases[bad[0]], "original", expected[bad[0]], "mutant", replay(cases[bad[0]]))
