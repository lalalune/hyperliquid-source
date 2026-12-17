"""Offline #115. Trace the non-Ok edges and byte origins through caller cleanup."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE record VA, start, exclusive end
BOUNDS = [
    (0xebc098, 0x446aef0, 0x446af68),
    (0x12a4e04, 0x446af70, 0x446b06e),
    (0xe8ae34, 0x421a8b0, 0x421a9cc),
    (0x118c3e4, 0x2c47660, 0x2c4d2e9),
    (0x135c0c8, 0x55aca20, 0x55b271b),
    (0x135c4d8, 0x55b2720, 0x55b841b),
]
# coin instruction, common failure block, cleanup call
SITES = [(0x2c48ec5, 0x2c4a54e, 0x2c9cf60),
         (0x55ae285, 0x55af90e, 0x5638940),
         (0x55b3f85, 0x55b560e, 0x5638940)]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, start):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def read_target():
    with TARGET.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
        print("RE-007 #3920 node115", SHA, "capstone", cs.__version__)
        f.seek(0)
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame")
        text = elf.get_section_by_name(".text")
        records = eh.data()
        for record, start, end in BOUNDS:
            off = record - eh["sh_addr"]
            size, back, delta, length = struct.unpack_from("<IIiI", records, off)
            cie = off + 4 - back
            assert size >= 12 and off + 4 + size <= len(records)
            assert records[cie+4:cie+8] == bytes(4)
            # zR and zPLR, both with PC-relative signed four-byte start.
            assert records[cie+8:cie+17] == bytes.fromhex("017a5200017810011b") or (
                records[cie+8:cie+18] == bytes.fromhex("017a504c520001781007")
                and records[cie+24] == 0x1b)
            assert record + 8 + delta == start and start + length == end
            assert text["sh_addr"] <= start < end <= text["sh_addr"] + text["sh_size"]
            print(f"FDE {record:#x} [{start:#x},{end:#x})")
        slots = {0x64e7c60: 0x446aef0, 0x64e6a68: 0x446af70,
                 0x64e69b8: 0x421a8b0, 0x64df4a0: 0x635de30}
        rel = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        assert sorted((s, t, a) for s, t, a in rel if s in slots) == sorted(
            (s, 8, a) for s, a in slots.items())
        for s, a in slots.items():
            print(f"RELATIVE {s:#x} -> {a:#x}")
        for _, start, end in BOUNDS:
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            yield start, f.read(end - start)


def expect(ins, pc, *lines):
    for line in lines:
        i = ins[pc]
        assert i.mnemonic + " " + i.op_str == line, (hex(pc), i.op_str, line)
        pc += i.size
    return pc


def indirect(ins, pc, op, slot):
    i = ins[pc]
    assert i.mnemonic == op and i.op_str.startswith("qword ptr [rip + ")
    assert pc + i.size + i.disp == slot
    return pc + i.size


def lookup(bodies):
    coin = decode(bodies[0x446aef0], 0x446aef0)
    expect(coin, 0x446aeff, "mov r15, rdi")
    expect(coin, 0x446af53, "mov rdi, r15")
    assert indirect(coin, 0x446af62, "jmp", 0x64e6a68) == 0x446af68
    name = decode(bodies[0x446af70], 0x446af70)
    expect(name, 0x446af7e, "mov rbx, rdi", "test rcx, rcx", "je 0x446afee",
           "mov r14, rcx", "mov rax, qword ptr [rsi + 0x10]", "mov cx, 0x156",
           "test rax, rax", "je 0x446b015")
    expect(name, 0x446afb0, "add r12, 0x510", "add r13, -0x510", "je 0x446b011")
    expect(name, 0x446b011, "mov cx, 0x156", "mov word ptr [rbx], cx", "mov rax, rbx")
    print("nonempty prefix: count=0 or exhausted -> word 0x156 at result+0")


def trace(block, base, cleanup, skip):
    """Symbolic byte labels. Split at the cleanup calls and retain only saved registers."""
    ins = decode(block, base)
    stack = dict(enumerate(range(112), 0xf0))
    regs = {"ebx": [0, 1]}
    output = {}
    aliases = {"eax": "rax", "ax": "rax", "bx": "ebx"}

    def location(i, operand):
        if operand.type == X86_OP_REG:
            key = i.reg_name(operand.reg)
            return regs, aliases.get(key, key)
        assert operand.type == X86_OP_MEM and not operand.mem.index
        name = i.reg_name(operand.mem.base)
        assert name in ("rbp", "rsp")
        return (output if name == "rbp" else stack), operand.mem.disp

    def moves(pc, stop):
        while pc < stop:
            i = ins[pc]
            assert i.mnemonic in ("mov", "movzx", "movaps", "movdqa", "movapd")
            dst, src = i.operands
            if src.type == X86_OP_IMM:
                labels = [("literal", src.imm)]
            else:
                bank, key = location(i, src)
                labels = bank[key][:src.size] if bank is regs else [
                    bank[key+j] for j in range(src.size)]
            bank, key = location(i, dst)
            if bank is regs:
                bank[key] = labels
            else:
                assert len(labels) == dst.size
                for j, value in enumerate(labels):
                    bank[key+j] = value
            pc += i.size
        assert pc == stop

    moves(base, base+0xeb)
    pc = expect(ins, base+0xeb, "lea rdi, [rsp + 0x3f0]", f"call {cleanup:#x}",
                "mov rbp, qword ptr [rsp + 0x20]", "mov rsi, qword ptr [rsp + 0x310]",
                "test rsi, rsi", f"je {base+0x11a:#x}")
    if not skip:
        pc = expect(ins, pc, "mov rdi, qword ptr [rsp + 0x318]", "xor edx, edx")
        assert indirect(ins, pc, "call", 0x64df4a0) == base+0x11a
    regs = {k: regs[k] for k in ("ebx", "r14")}
    pc = expect(ins, base+0x11a, "movzx eax, bx", "cmp eax, 0x1a2")
    assert ins[pc].mnemonic == "je"  # same failed tag, fall through
    moves(pc + ins[pc].size, base+len(block))
    assert output.pop(0) == ("literal", 15), "outer discriminator"
    assert output == dict(enumerate(range(112), 16)), "misrouted result bytes"


def caller(start, data, site, failure, cleanup):
    ins = decode(data, start)
    expect(ins, start+0x14, "mov qword ptr [rsp + 0x20], rdi")
    pc = expect(ins, site-8, "lea rdi, [rsp + 0xf0]")
    for slot in (0x64e7c60, 0x64e69b8):
        call = pc
        pc = indirect(ins, pc, "call", slot)
        if slot == 0x64e7c60:
            pc = expect(ins, pc, "movabs r14, 0x8000000000000000")
        pc = expect(ins, pc, "movzx ebx, word ptr [rsp + 0xf0]", "cmp ebx, 0x1a2",
                    f"jne {failure:#x}")
        print(f"{call:#x} via {slot:#x}: !=0x1a2 -> {failure:#x}")
        if slot == 0x64e7c60:
            pc = expect(ins, pc, "mov r15, qword ptr [rsp + 0xf8]",
                        "mov rsi, qword ptr [rsp + 0x318]", "mov rdx, qword ptr [rsp + 0x320]",
                        "lea rdi, [rsp + 0xf0]", "mov rcx, r15")
    expect(ins, pc, "cmp qword ptr [r15 + 0x378], r14")
    branch = ins[pc + ins[pc].size]
    assert branch.mnemonic == "jne" and branch.operands[0].imm in ins
    expect(ins, branch.address+branch.size, "mov bx, 0x156", f"jmp {failure+0xeb:#x}")
    block = data[failure-start:failure-start+0x18f]
    assert failure in ins and failure+len(block) in ins
    print(f"{failure+0x178:#x} final stores: {block[0x178:].hex(' ')}")
    for skip in (True, False):
        trace(block, failure, cleanup, skip)
    print(f"cleanup {cleanup:#x} both paths: out[0]=15, out[16:128]=result[0:112]; "
          f"sentinel 0x156 bypasses staging to {failure+0xeb:#x}")
    # Change the actual final r14 store displacement, keeping a valid instruction.
    bad = bytearray(block)
    assert bad[0x17f] == 0x18
    bad[0x17f] = 0x20
    try:
        trace(bad, failure, cleanup, False)
    except AssertionError as e:
        assert str(e) == "misrouted result bytes"
        print(f"REJECT {failure+0x17f:#x} +0x18 -> +0x20:", e)
    else:
        raise AssertionError("accepted corrupt store")


if __name__ == "__main__":
    bodies = dict(read_target())
    lookup(bodies)
    for (_, address, _), args in zip(BOUNDS[3:], SITES, strict=True):
        caller(address, bodies[address], *args)
