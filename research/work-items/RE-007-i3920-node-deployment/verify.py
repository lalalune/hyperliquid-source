#!/usr/bin/env python3
"""Offline #115 dispatch, DEX selection, cap group and fee-share evidence (#3920)."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Image, TARGET, TARGET_NAMES  # noqa: E402

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Each key is the FDE start. Check the complete instruction stream before
# extracting any sites. A tuple is a RIP-relative slot and the resolved VA.
SITES = {
    0x36c5a80: {0x36c5aee: "add rdi, 8", 0x36c5af2: (0x64e8fa0, 0x37bdec0)},
    0x37bdec0: {
        0x37bdec3: "mov eax, 1", 0x37bdec8: "lea edx, [rcx - 3]",
        0x37bdecb: "cmp edx, 0xe", 0x37bdece: "jae 0x37bded1", 0x37bded0: "ret",
        0x37bded1: "cmp ecx, 2", 0x37bded4: "jb 0x37bded0",
    },
    0x2bda7c0: {0x2bdb124: "add r15, 8", 0x2bdb131: "mov rcx, r15", 0x2bdb134: 0x2c1c680},
    0x2c1c680: {
        0x2c1c6a2: 0x2a8ab70, 0x2c1c736: "lea rbp, [r14 + 0x3ca0]",
        0x2c1c795: "mov rax, qword ptr [r14 + 0xb78]",
        0x2c1c916: "mov word ptr [rax + 0x10], 0x120", 0x2c1c92f: 0x2947ff0,
        0x2c1c971: 0x2c202b0, 0x2c1c9ac: 0x2c206b0,
        0x2c1c9c7: "movdqu xmm0, xmmword ptr [r12]", 0x2c1c9e1: 0x29467e0,
    },
    0x2947ff0: {
        0x2948008: "movzx ecx, byte ptr [rsi]",
        0x2948061: "mov rcx, qword ptr [rsi + 0x88]", 0x2948068: "cmp rcx, 0x65",
        0x2948076: "mov word ptr [rbx], 0x158", 0x294811a: "add rsi, 8",
        0x294812a: 0x2c66fe0, 0x29482a5: (0x64e6a68, 0x446af70),
        0x29482de: "mov word ptr [rsp], 0x156",
        0x29482ef: "cmp r14, qword ptr [r15 + r12 + 0x378]",
        0x294830d: "cmp qword ptr [r15 + 0x408], rax",
        0x29485a6: "movzx r14d, byte ptr [r14 + 0x3d]",
    },
    0x2c46270: {0x2c46dc4: "xor r8d, r8d", 0x2c46dc7: (0x64e7c38, 0x38b3f90)},
    0x2c66fe0: {
        0x2c66ff4: "mov rax, qword ptr [rdx + 0x18]", 0x2c66ff8: "cmp rax, 0x2711",
        0x2c66ffe: "jb 0x2c6700e", 0x2c67000: "mov word ptr [rbx], 0x158",
        0x2c670ff: 0x2c66560, 0x2c6712a: "cmp rax, qword ptr [r13 + 0x50]",
        0x2c67130: "mov ax, 0xf8", 0x2c6720a: "mov ax, 0xf8",
    },
    0x2c66560: {
        0x2c66575: "cmp r14, 0x64", 0x2c66607: (0x64e6a68, 0x446af70),
        0x2c6662c: (0x64e69b8, 0x421a8b0), 0x2c6664c: "mov ax, 0x158",
    },
    0x2c47660: {
        0x2c4786b: 0x2c66fe0, 0x2c478ad: "mov cl, 0xe",
        0x2c49015: 0x24a4e60, 0x2c490a3: 0x2c4efa0, 0x2c4912b: 0x2c44900,
    },
    0x4485840: {
        0x4485863: "imul rax, rdx, 0x2710", 0x448588b: "shl rdx, 5",
        0x448588f: "mov r14, qword ptr [rax + rdx + 0x20]", 0x44858b2: "je 0x4485968",
        0x4485968: "xor edx, edx", 0x448596a: "xor eax, eax", 0x448596c: "jmp 0x448597b",
        0x448597b: "test r14, r14", 0x448597e: "setns cl", 0x4485983: "and al, cl",
    },
    0x2c0e9a0: {0x2c0eca7: 0x2948700},
    0x2c58950: {0x2c58992: "mov eax, 0x20", 0x2c589a5: "mov r13, qword ptr [rcx + rax]"},
    0x2c57b00: {0x2c57b47: "mov r13d, 0x20", 0x2c57bcb: "mov rax, qword ptr [r12 + r13]"},
    0x2948700: {
        0x2948a4f: "mov r15, qword ptr [r12 + 0x20]",
        0x2948a54: "cmp r15, qword ptr [r14 + 0xb8]", 0x2948a5b: "jae 0x2948e62",
        0x2948a66: "cmp rdx, 0x65", 0x2948a6a: "jae 0x2948c07",
        0x2948a7a: (0x64e50c8, 0x421e240), 0x2948aa3: 0x2c58880,
        0x2948c0b: "mov word ptr [rbx + 0x10], 0x158",
        0x2948e62: "mov word ptr [rbx + 0x10], 0xfa",
    },
    0x421e240: {
        0x421e251: "mov bx, 0x13b", 0x421e274: (0x64e4e60, 0x43099f0),
        0x421e299: "mov qword ptr [rsp + 0x18], 0x3e8", 0x421e4d4: "mov bx, 0x1a2",
    },
    0x2c58880: {
        0x2c5888d: "cmp rcx, 0x186a0", 0x2c58894: "jbe 0x2c588b2",
        0x2c58896: "mov word ptr [rdi], 0xee", 0x2c588b9: "imul r8, rdx, 0x158",
        0x2c588c0: "mov r9, qword ptr [rax + r8 + 0x118]", 0x2c588c8: "cmp rdx, 0xc3",
        0x2c588cf: "ja 0x2c58905", 0x2c588d1: "cmp byte ptr [rsi + 0xb9a], 3",
        0x2c588d8: "jne 0x2c58905", 0x2c588da: "test r9, r9", 0x2c588dd: "je 0x2c5890a",
        0x2c588df: "cmp r9, rcx", 0x2c588e2: "jbe 0x2c5891d", 0x2c588e4: "test rcx, rcx",
        0x2c588e7: "jne 0x2c5890a", 0x2c588e9: "mov word ptr [rdi], 0xee",
        0x2c58905: "cmp r9, rcx", 0x2c58908: "jbe 0x2c5891d",
        0x2c5890d: "mov qword ptr [rax + 0x118], rcx", 0x2c58914: "mov word ptr [rdi], 0x1a2",
        0x2c5891d: "mov word ptr [rdi], 0xee",
    },
}
TABLES = {
    (0x79b6e0, 68): 0x36c5aee, (0x609f00, 68): 0x2bdb124,
    (0x5fe5ac, 0): 0x2948061, (0x5fe5ac, 1): 0x2948061,
    (0x5fe5ac, 7): 0x294811a, (0x5fe5f4, 9): 0x2948a4f,
    (0x60aeac, 9): 0x2c58992, (0x60ae6c, 9): 0x2c57b47,
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_site(image, ins):
    if ins.mnemonic in ("call", "jmp"):
        op, = ins.operands
        if op.type == X86_OP_IMM and ins.mnemonic == "call":
            return op.imm
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            slot = ins.address + ins.size + ins.disp
            return slot, int(image.slots[slot], 16)
    return f"{ins.mnemonic} {ins.op_str}".strip()


def check_site(image, ins, expected):
    observed = read_site(image, ins)
    require(observed == expected, f"{ins.address:#x}: {observed!r} != {expected!r}")


def verify():
    raw = (ROOT / TARGET).read_bytes()
    require(sha256(raw).hexdigest() == DIGEST, "wrong target")
    print(f"{DIGEST}  {TARGET}")
    image = Image(raw, TARGET_NAMES)
    ro = image.secs[".rodata"]

    def table(addr, size):
        relative = addr - ro["address"]
        require(0 <= relative <= ro["size"] - size, ".rodata range")
        offset = relative + ro["offset"]
        return raw[offset:offset + size]

    for index in (27, 68):
        value = table(0x79dd60 + index, 1)[0]
        require(value == 3, "user admission class")
        print(f"0x79dd60[{index}] = {value}")
    for (base, index), expected in TABLES.items():
        offset, = unpack("<i", table(base + 4 * index, 4))
        require(base + offset == expected, f"wrong table arm at {base:#x}[{index}]")
        print(f"{base:#x}[{index}] {offset:+#x} -> {expected:#x}")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    counts = total = 0
    for start, checks in SITES.items():
        end = image.fdes[start]["end"]
        body = image.body(start, end - start)
        decoded = {i.address: i for i in md.disasm(body, start)}
        require(sum(i.size for i in decoded.values()) == end - start, f"decode at {start:#x}")
        total += len(body)
        print(f"\nFDE [{start:#x},{end:#x}) {len(body)} bytes sha256 {sha256(body).hexdigest()}")
        for site, expected in checks.items():
            ins = decoded[site]
            check_site(image, ins, expected)
            extra = " -> %#x -> %#x" % expected if isinstance(expected, tuple) else ""
            print(f"{site:#x} {ins.bytes.hex():24} {ins.mnemonic} {ins.op_str}{extra}".rstrip())
            counts += 1
    # Re-decode changed copies, bypassing the digest check only in these
    # local controls. Each change leaves the instruction length intact.
    controls = {0x2bdb134: 0, 0x2c66ff8: 1, 0x2c588c8: 1, 0x2c5890d: 1}
    for site, byte in controls.items():
        start, = [s for s, sites in SITES.items() if site in sites]
        size = next(md.disasm(image.body(start, image.fdes[start]["end"] - start)[site-start:], site)).size
        changed = bytearray(image.body(start, image.fdes[start]["end"] - start)[site-start:site-start + size])
        changed[-1 - byte] ^= 1
        ins, = md.disasm(bytes(changed), site)
        try:
            check_site(image, ins, SITES[start][site])
        except ValueError as error:
            print("rejected", error)
        else:
            raise ValueError("accepted damaged site")
    print(f"PASS {len(SITES)} FDEs ({total} bytes decoded), {counts} selected instructions, "
          f"{len(TABLES)} table entries, 2 class bytes, {len(controls)} controls")


if __name__ == "__main__":
    verify()
