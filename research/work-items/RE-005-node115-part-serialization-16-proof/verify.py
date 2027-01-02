"""Offline ELF facts and differential checks for RE-005 #3907."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

packet = Path(__file__).resolve().parent
root = packet.parents[2]
src = root / "src/node115-field1-5-varint-reader/lib.rs"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
slow = 0x5822710
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-005 #3907 python3", packet.relative_to(root) / "verify.py")
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
with (root / "artifacts/node/115/hl-node").open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    print("node #115", digest)
    f.seek(0)
    elf = ELFFile(f)

    def read(section, va, n):
        sec = elf.get_section_by_name(section)
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - n
        f.seek(sec["sh_offset"] + off)
        return f.read(n)

    cie = 0xca6ed8
    assert read(".eh_frame", cie + 8, 9) == bytes.fromhex("017a5200017810011b")
    bodies = {}
    for fde, start, size in [(0xd8bc98, 0x2cd7bb0, 229), (0xf9c470, 0x5821340, 229),
                             (0xf9c728, 0x5822700, 14), (0xf9c73c, slow, 316)]:
        back, delta, span = struct.unpack("<IiI", read(".eh_frame", fde + 4, 12))
        assert fde + 4 - back == cie and (fde + 8 + delta, span) == (start, size)
        bodies[start] = read(".text", start, size)
        print(f"FDE {fde:#x} {start:#x}..{start+size:#x} {span}")
    table = read(".rodata", 0x935c34, 16)
    reloc = {off: add for off, info, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    assert (reloc[0x64e7f80], reloc[0x64e7f78]) == (slow, 0x5822700)


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def xref(i, dest):
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = i.address + i.size + i.disp
    assert reloc[slot] == dest
    print(f"{i.address:#x} call [{slot:#x}] -> {dest:#x}")


for base in (0x2cd7bb0, 0x5821340):
    code = decode(base, bodies[base])
    assert code[base+0x2d].op_str == "rax, 8"
    branch = code[base+0x31]
    assert branch.mnemonic == "jbe" and branch.operands[0].imm == base+0xa1
    assert code[base+0xa1].op_str == "rsi, 0x10"
    assert code[base+0xa8].bytes == b"\x31\xd2"
    print(f"{branch.address:#x} jbe {base+0xa1:#x} (len <= 8), xor edx,edx")
    xref(code[base+0xaa], slow)

code = decode(slow, bodies[slow])
for va in (0x5822829, 0x5822841):
    xref(code[va], 0x5822700)
for va in (0x5822715, 0x5822718, 0x582271d, 0x5822721, 0x5822725, 0x5822729, 0x582272c, 0x5822730, 0x5822755, 0x5822760,
           0x5822766, 0x582276d, 0x5822771, 0x5822774, 0x5822777, 0x582277b, 0x5822784, 0x5822788,
           0x5822791, 0x5822795, 0x582279c, 0x58227af, 0x58227cc, 0x58227f6,
           0x5822810, 0x5822814, 0x582281f, 0x5822824, 0x5822837, 0x582283c):
    i = code[va]
    print(hex(va), i.mnemonic, i.op_str)


def payload_paths(data, entries):
    ins = decode(slow, data)
    lea = ins[0x5822766]
    base = lea.address + lea.size + lea.disp
    assert base == 0x935c34
    targets = [base + d for d in struct.unpack("<4i", entries)]
    assert targets[3] == 0x582281c
    widths = {}
    for marker, dest in enumerate(targets[:3], 251):
        cmp = ins[dest]
        assert cmp.mnemonic == "cmp" and cmp.op_str.startswith("rax, ")
        width = cmp.operands[1].imm
        jump = ins[dest + cmp.size]
        assert jump.mnemonic == "jae"
        assert ins[jump.address + jump.size].operands[1].imm == width
        pc = jump.operands[0].imm
        path = []
        while pc != 0x5822810:
            i = ins[pc]
            path.append(i)
            assert len(path) <= 16
            pc = i.operands[0].imm if i.mnemonic == "jmp" else pc + i.size
        load, = [i for i in path if "[rcx + 1]" in i.op_str]
        swap, = [i for i in path if i.mnemonic in ("rol", "bswap")]
        assert width == load.operands[1].size + 1 == swap.operands[0].size + 1
        assert swap.op_str == {3: "cx, 8", 5: "eax", 9: "rax"}[width]
        index = path.index(swap) + 1
        if width == 3:
            assert path[index].mnemonic == "add" and path[index].operands[1].imm == -3
            index += 1
        test, select = path[index:index+2]
        assert (test.mnemonic, test.op_str) == ("test", "dl, dl")
        assert select.mnemonic == "cmove", "wrong selector polarity"
        assert select.op_str == {3: "ecx, r8d", 5: "eax, r8d", 9: "rax, r8"}[width]
        widths[marker] = width
    return widths


widths = payload_paths(bodies[slow], table)
for va, i in code.items():
    if i.mnemonic in ("rol", "bswap", "cmove") or i.op_str == "dl, dl":
        print(hex(va), i.mnemonic, i.op_str)
print("jump table marker -> total width", widths)
bad = bytearray(bodies[slow])
pos = 0x582280c - slow + code[0x582280c].size - 2
assert bad[pos] == 0x44
bad[pos] = 0x45
try:
    payload_paths(bad, table)
except AssertionError as exc:
    assert str(exc) == "wrong selector polarity"
    print("REJECT 0x582280c cmove -> cmovne:", exc)
else:
    raise AssertionError("accepted corrupt instruction")


def expected(marker, n, selector):
    if isinstance(marker, bool) or not 0 <= marker <= 255 or isinstance(n, bool) or n < 0:
        raise ValueError("marker/n out of range: %r %r" % (marker, n))
    if not n:
        return 0, 1, 0
    if marker < 251:
        return 18, marker, 1
    if marker >= 254:
        return 3, 0x504 if marker == 254 else 0x50c, 1
    width = widths[marker]
    if n < width:
        return 0, width - n, 1
    raw = bytes.fromhex("80 01 02 03 04 05 06 07")[:width-1]
    return 18, int.from_bytes(raw, "big" if selector else "little"), width


rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
print("lib.rs sha256", hashlib.sha256(src.read_bytes()).hexdigest())
with tempfile.TemporaryDirectory(dir=root / "work") as d:
    lib = Path(d) / "libreader.rlib"
    exe = Path(d) / "probe"
    name = "node115_field1_5_varint_reader"
    flags = rust + ["--edition=2024", "-O"]
    subprocess.run(flags + ["--crate-name", name, "--crate-type=rlib", src, "-o", lib], check=True)
    subprocess.run(flags + [packet / "probe.rs", "--extern", f"{name}={lib}", "-o", exe], check=True)
    rows = subprocess.check_output([exe], text=True).splitlines()
cases = ((m, n, s) for s in (0, 1, 2, 128, 255) for m in range(256) for n in range(11))
for row, case in zip(rows, cases, strict=True):
    actual = tuple(map(int, row.split()))
    assert actual == expected(*case), (case, actual, expected(*case))
    if case[0] == 253 and case[1] in (8, 9) and case[2] in (0, 128):
        print(case, "tag/value-or-deficit/used", row)
print("PASS", len(rows), "Rust outcomes and cursor offsets")
