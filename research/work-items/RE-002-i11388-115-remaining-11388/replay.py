# SPDX-License-Identifier: MIT
"""Run from repository root. Only static ELF data and compiler output are read."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = {0x5821940: 342, 0x5821150: 243, 0x5821250: 229, 0x5825670: 633,
       0x4e04cc0: 457, 0x5824b60: 249}
RUST = ["rustup", "run", "1.95.0", "rustc"]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def frames(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1048576), b""):
        digest.update(chunk)
    require(digest.hexdigest() == SHA, "target")
    elf = ELFFile(stream)
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    base, data = hdr["sh_addr"], hdr.data()
    require(data[:4] == bytes([1, 27, 3, 59]), "header encoding")
    require(len(data) == 12 + 8 * int.from_bytes(data[8:12], "little"), "count")
    found = {}
    for pc, ptr in struct.iter_unpack("<ii", data[12:]):
        start = base + pc
        if start not in FDE:
            continue
        addr = base + ptr
        stream.seek(next(elf.address_offsets(addr)))
        length, cie, delta, size = struct.unpack("<IIiI", stream.read(16))
        require(length >= 12 and cie and addr + 8 + delta == start
                and size == FDE[start] and start not in found, "FDE")
        stream.seek(next(elf.address_offsets(start)))
        body = stream.read(size)
        require(sum(i.size for i in CS.disasm(body, start)) == size, "decode")
        print(f"FDE {addr:#x} [{start:#x},{start+size:#x})", hashlib.sha256(body).hexdigest())
        found[start] = body
    require(found.keys() == FDE.keys(), "missing extent")
    return found


# Selected Intel-syntax obligations, independent of full image/body hashes.
PINS = {
    0x5821961: "mov qword ptr [rsp + 0x50], 0",
    0x5821974: "call 0x5821150", 0x582198b: "test ecx, ecx",
    0x582198d: "jne 0x5821a20", 0x58219a4: "call 0x5825670",
    0x58219b0: "jne 0x58219bf", 0x5821a5c: "mov byte ptr [rbx + 8], al",
    0x5821164: "add rax, 4", 0x5821168: "mov qword ptr [rsi + 0x20], rax",
    0x582116f: "jbe 0x5821179", 0x582117d: "cmp rax, 4",
    0x582118a: "cmp edx, 0xfb", 0x5821192: "mov r8d, 1",
    0x5821264: "add rax, 8", 0x5821268: "mov qword ptr [rsi + 0x20], rax",
    0x582126f: "jbe 0x5821279", 0x582127d: "cmp rax, 8",
    0x582128a: "cmp rdx, 0xfb", 0x5821293: "mov r8d, 1",
    0x582567e: "mov r14, rdx", 0x582568c: "call 0x5821250",
    0x58256b1: "shl rax, 5", 0x58256bf: "mov qword ptr [r15 + 0x20], rax",
    0x58256c6: "jbe 0x58256f7", 0x58256c8: "mov byte ptr [rbx], 2",
    0x5825777: "dec rbp", 0x5825790: "add rax, -0x20",
    0x5825794: "mov qword ptr [r15 + 0x20], rax", 0x58257a0: "call r14",
    0x58257be: "je 0x5825812", 0x5825820: "movups xmmword ptr [rbx], xmm0",
    0x4e04ce0: "call 0x5824b60", 0x4e04d82: "mov rsi, r12",
    0x4e04d85: "call 0x5824b60", 0x4e04d91: "jne 0x4e04dcd",
    0x4e04de5: "mov byte ptr [rbx + 8], al", 0x4e04df0: "mov qword ptr [rbx], 1",
    0x5824b79: "call 0x5821250", 0x5824b96: "add rax, r15",
    0x5824b9f: "mov qword ptr [r14 + 0x20], rax", 0x5824ba6: "jbe 0x5824bd4",
    0x5824ba8: "mov byte ptr [rbx], 2", 0x5824bd8: "sub rbp, r15",
    0x5824bdb: "jae 0x5824be2", 0x5824bdd: "mov byte ptr [rbx], 1",
    0x5824c30: "mov qword ptr [r14 + 0x10], r13",
    0x5824c34: "mov qword ptr [r14 + 0x18], rbp",
}


def inspect(bodies):
    ins = {i.address: i for start, body in bodies.items() for i in CS.disasm(body, start)}
    for va, expected in PINS.items():
        i = ins.get(va)
        require(i and i.mnemonic + " " + i.op_str == expected, hex(va))
    lea = ins[0x5821993]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rdx, [rip ")
            and lea.address + lea.size + lea.disp == 0x4e04cc0, "callback")
    return ins


def oracle(ins, limit, a, b, short):
    # Cumulative charge at each checkpoint, cursor before each charged operation.
    t, n, stride = (ins[x].operands[1].imm for x in (0x5821164, 0x5821264, 0x58256b1))
    base = t + n
    reserved = base + (2 << stride)
    row1 = reserved + ins[0x5825790].operands[1].imm
    row2 = row1 + 2*n + 1 + a + ins[0x5825790].operands[1].imm
    checks = [(t, 0), (base, 1), (reserved, 2),
              (row1+n, 2), (row1+n+1, 3), (row1+2*n+1, 4), (row1+2*n+1+a, 5),
              (row2+n, 5+a), (row2+n+1, 6+a), (row2+2*n+1, 7+a),
              (row2+2*n+1+b, 8+a)]
    for charge, pos in checks:
        if charge > limit:
            return (2, pos, charge)
    return (1 if short else 18, pos if short else pos+b, charge)


def compare(ins, control):
    flags = ["--edition=2021", "--crate-type=lib", "--target=x86_64-unknown-linux-gnu",
             "--emit=obj", "-O", "-Coverflow-checks=yes"]
    if control:
        flags += ["--cfg", "without_guard"]
    print(" ".join(RUST + flags), "probe.rs -o probe.o")
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        subprocess.run(RUST + flags + [HERE / "probe.rs", "-o", obj], check=True)
        with obj.open("rb") as f:
            raw, = (s.data() for s in ELFFile(f).iter_sections()
                    if s.name.startswith(".rodata.") and "RESULTS" in s.name)
    require(len(raw) == 86*12, "table size")
    misses = 0
    for limit in range(86):
        row = []
        for j, a in enumerate((23, 23, 11, 11)):
            offset = limit*12 + j*3
            got = tuple(raw[offset:offset+3])
            want = oracle(ins, limit, a, 34-a, j % 2)
            row.append("/".join(map(str, got)))
            if got != want:
                require(control and want[0] == 1 and got == (0, *want[1:]), "outcome")
                misses += 1
        print(limit, *row)
    print("mismatches", misses, "/ 344")
    require(misses == (8 if control else 0), "mismatch count")


print(HERE.name, SHA, "python3 -I research/work-items/" + HERE.name + "/replay.py")
print(platform.python_version(), capstone.__version__, elftools.__version__,
      subprocess.check_output(RUST + ["-V"], text=True).strip())
with open("artifacts/node/115/hl-node", "rb") as f:
    bodies = frames(f)
instructions = inspect(bodies)
for va in sorted(PINS.keys() | {0x5821993}):
    i = instructions[va]
    print(hex(va), i.mnemonic, i.op_str)
for va in (0x5821993, 0x58256b1, 0x5825790, 0x4e04d85, 0x5824ba6, 0x5824bdd):
    start = next(s for s in bodies if s <= va < s + len(bodies[s]))
    changed = bytearray(bodies[start])
    changed[va-start+instructions[va].size-1] ^= 1
    try:
        inspect({**bodies, start: bytes(changed)})
    except ValueError as error:
        print("rejected", hex(va), error)
    else:
        raise ValueError("mutation accepted")
compare(instructions, True)
compare(instructions, False)
