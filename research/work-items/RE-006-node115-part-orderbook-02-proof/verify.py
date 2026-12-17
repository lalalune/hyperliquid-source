"""Static RE-006 replay. Run from the repository root with Python 3."""
import hashlib
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile


def require(condition, message):
    if not condition:
        raise ValueError(message)


# Focused operands, including the two stack copies that carry the selected
# qwords. Addresses below are relative to the 0x2d00000 VA region.
FACTS = """
35480 mov rdx, qword ptr [rbp + r13]
354a5 call 0x2d32de0
354aa add r13, 8
354b1 jne 0x2d35480
32df4 mov r12, r8
32e1d lea rdi, [rsp + 0x10]
32e2d call 0x2d2c6e0
2c6f4 mov r15, rdi
2c844 xorps xmm0, xmm0
2c847 movaps xmmword ptr [r15], xmm0
2c84b jmp 0x2d2cdee
2ccdd mov qword ptr [r15], 1
2cce4 jmp 0x2d2cdee
2cddb mov qword ptr [r15 + 8], 1
2cde7 mov qword ptr [r15], 0
2cdee mov rax, r15
2ce02 ret
32e32 cmp dword ptr [rsp + 0x10], 1
32e37 jne 0x2d32ed0
32ea3 call 0x2df6730
32eb3 js 0x2d330fc
32eb9 je 0x2d330fc
32ecb jmp 0x2d330fc
3310d ret
32ef7 movups xmm0, xmmword ptr [rsp + 0x18]
32efc movups xmm1, xmmword ptr [rsp + 0x28]
32f1b movaps xmmword ptr [rsp + 0xa0], xmm1
32f23 movaps xmmword ptr [rsp + 0x90], xmm0
32f2b movzx ebx, byte ptr [rsp + 0x90]
32f33 lea rax, [rsp + 0x98]
32f3b lea rcx, [rsp + 0xa8]
32f43 test bl, 1
32f46 cmovne rcx, rax
32f4a movabs rax, 0x346dc5d63886594b
32f54 mul qword ptr [rcx]
32f57 shr rdx, 0xb
32f5b cmp rdx, qword ptr [r12 + 0x7d0]
32f63 jae 0x2d3310e
33118 lea rdi, [rip - 0x255ff0d]
33135 mov esi, 0x2b
3313a call qword ptr [rip + 0x37ac560]
33140 ud2
32f69 imul rbp, rdx, 0x510
32f70 add rbp, qword ptr [r12 + 0x7c8]
32f8a call 0x44e0810
32f8f test bl, 1
32f92 je 0x2d32fae
32f9c lea rsi, [rsp + 0x98]
32fa4 mov rdx, rbp
32fa7 call 0x2a81a70
32fac jmp 0x2d32fc6
32fb6 lea rsi, [rsp + 0x98]
32fbe mov rdx, rbp
32fc1 call 0x2a81140
"""


def check(windows, verbose):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    decoded = {}
    for start, data in windows.items():
        ins = {i.address: i for i in md.disasm(bytes(data), start)}
        require(sum(i.size for i in ins.values()) == len(data), "decode gap")
        for i in ins.values():
            if i.group(capstone.CS_GRP_JUMP):
                require(i.operands[0].imm in ins, f"branch outside decode {i.address:x}")
        decoded.update(ins)
        if verbose:
            print(f"FDE {start:x}..{start+len(data):x} {len(ins)} instructions")
    for line in FACTS.strip().splitlines():
        addr, expected = line.split(" ", 1)
        i = decoded[0x2d00000 + int(addr, 16)]
        actual = (i.mnemonic + " " + i.op_str).strip()
        require(actual == expected, f"{i.address:x} got {actual}")
        if verbose:
            print(f"{i.address:x} {i.bytes.hex()} {actual}")
    return decoded


with Path("artifacts/node/115/hl-node").open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "digest")
    print("RE-006 #3915 node #115", digest, "Capstone", capstone.__version__)
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    # Shared zPLR CIE, final augmentation byte 0x1b = pcrel sdata4.
    cie = 0x103d604
    require(read(cie + 4, 10) == bytes(4) + b"\x01zPLR\0" and read(cie + 24, 1) == b"\x1b", "CIE")
    windows = {}
    for va, start, size in [(0x119c00c, 0x2d2c6e0, 2361),
                            (0x119c4f0, 0x2d32de0, 955),
                            (0x119c640, 0x2d34fc0, 1370)]:
        length, back, rel, span = struct.unpack("<IIii", read(va, 16))
        require((length, va + 4 - back, va + 8 + rel, span) == (80, cie, start, size), "FDE")
        windows[start] = bytearray(read(start, span))
    decoded = check(windows, True)
    lea = decoded[0x2d33118]
    literal = read(lea.address + lea.size + lea.disp, decoded[0x2d33135].operands[1].imm)
    require(literal == b"called `Result::unwrap()` on an `Err` value", "failure message")
    print(literal.decode())

# A tighter bound than one unit in the numerator of x / 10000 ensures
# that even residue 9999 cannot round up.
m = decoded[0x2d32f4a].operands[1].imm
scale = 1 << (64 + decoded[0x2d32f57].operands[1].imm)
error = m * 10000 - scale
require(0 <= error * (2**64 - 1) < scale, "division bound")
print("reciprocal excess", error)
for addr, delta in [(0x2d32f46, 2), (0x2d32f57, 3), (0x2d32f63, 1), (0x2d32fa7, 1)]:
    bad = windows.copy()
    data = bad[0x2d32de0] = windows[0x2d32de0].copy()
    data[addr - 0x2d32de0 + delta] ^= 1
    try:
        check(bad, False)
    except ValueError as exc:
        require(str(exc).startswith(f"{addr:x} got "), str(exc))
        print("rejected", exc)
    else:
        raise ValueError("mutation accepted")
