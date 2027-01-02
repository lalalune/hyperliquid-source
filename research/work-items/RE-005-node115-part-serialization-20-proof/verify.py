"""Run at checkout root. Static #115 analysis only."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")
stream = open("artifacts/node/115/hl-node", "rb")
digest = hashlib.file_digest(stream, "sha256").hexdigest()
assert digest == TARGET
elf = ELFFile(stream)
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(section, va, size):
    if isinstance(va, bool) or isinstance(size, bool) or size <= 0:
        raise ValueError("read va/size must be positive int, not bool")
    sec = elf.get_section_by_name(section)
    delta = va - sec["sh_addr"]
    assert 0 <= delta <= sec["sh_size"] - size
    stream.seek(sec["sh_offset"] + delta)
    return stream.read(size)


decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
for start, end, fde, cie in [
    (0x232b860, 0x232b9a9, 0x10f9054, 0x103d604),
    (0x2cd6aa0, 0x2cd6dd1, 0xd8baec, 0xca6ed8),
    (0x29360e0, 0x293617b, 0xd6f020, 0xca6ed8),
]:
    # These .eh_frame records use pcrel sdata4.
    length, back, rel, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == cie
    assert fde + 8 + rel == start and start + span == end
    body = read(".text", start, span)
    ins = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == span
    branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    for i in branches:
        if i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
        else:
            assert i.address == 0x2cd6adb and i.op_str == "rax"
    print(f"FDE {fde:x} [{start:x},{end:x}) {len(ins)} instructions {len(branches)} branches")
    code.update(ins)

table = 0x60be4c
arms = [table + n for n in struct.unpack("<6i", read(".rodata", table, 24))]
assert arms == [0x2cd6b0b, 0x2cd6be6] + [0x2cd6add] * 4
assert all(a in code for a in arms)
print("size table", *map(hex, arms))


def check(i, expected):
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(i.address), actual, expected)


for va, expected in {
    0x232b876: "mov qword ptr [rsp + 0x40], 0",
    0x232b895: "lea rdx, [rsp + 0x30]",
    0x232b89d: "call 0x2cd6aa0",
    0x232b8a2: "cmp dword ptr [rsp + 8], 8",
    0x232b8a9: "mov r13, qword ptr [rsp + 0x40]",
    0x232b8b1: "js 0x232b97c",
    0x232b8b9: "mov rdi, r13",
    0x232b8bc: "call qword ptr [rip + 0x41b3bbe]",
    0x232b8f0: "mov qword ptr [rsp + 0x18], r13",
    0x232b91a: "call 0x2cd6de0",
    0x2cd6acd: "lea rcx, [rip - 0x26cac88]",
    0x2cd6add: "mov rax, qword ptr [rdx + 0x10]",
    0x2cd6aeb: "inc rax",
    0x2cd6b38: "call 0x29360e0",
    0x2cd6b4b: "add r12, qword ptr [r15]",
    0x2cd6b4e: "jb 0x2cd6dc4",
    0x2cd6b54: "mov qword ptr [r15], r12",
    0x2cd6b66: "call 0x29360e0",
    0x2cd6bbc: "call 0x2702730",
    0x2cd6bfe: "mov qword ptr [rdx], rax",
    0x2cd6c01: "mov rcx, qword ptr [rbx + 0x18]",
    0x2cd6c10: "call 0x29360e0",
    0x2cd6c1b: "mov rcx, qword ptr [rbx + 8]",
    0x2cd6c27: "call 0x29360e0",
    0x2cd6c36: "mov rcx, qword ptr [rbx + 0x10]",
    0x2cd6c42: "call 0x29360e0",
    0x2cd6d04: "call 0x27880f0",
    0x2cd6d1d: "call 0x232d750",
    0x2cd6d36: "call 0x232d750",
    0x2cd6d65: "call 0x2a01180",
    0x29360e1: "cmp rcx, 0xfb",
    0x29360e8: "jae 0x29360f8",
    0x29360f3: "inc rax",
    0x29360f8: "cmp rcx, 0x10000",
    0x29360ff: "jae 0x293611f",
    0x293610a: "lea rax, [rcx + 1]",
    0x293610e: "mov qword ptr [rsi], rax",
    0x2936111: "lea rax, [rcx + 3]",
    0x2936117: "cmp rcx, -3",
    0x293611b: "jb 0x293615f",
    0x293611f: "shr rcx, 0x20",
    0x2936123: "jne 0x2936143",
    0x2936135: "lea rax, [rcx + 5]",
    0x2936153: "lea rax, [rcx + 9]",
    0x293615f: "mov qword ptr [rsi], rax",
}.items():
    check(code[va], expected)
    print(f"{va:x} {expected}")

va = 0x29360e1
bad = bytearray(code[va].bytes)
bad[-4] ^= 1
changed = next(decoder.disasm(bytes(bad), va))
check(changed, "cmp rcx, 0xfa")
try:
    check(changed, "cmp rcx, 0xfb")
except AssertionError:
    print("PASS rejected corrupted compact cutoff 251 -> 250")
else:
    raise AssertionError("corruption accepted")
