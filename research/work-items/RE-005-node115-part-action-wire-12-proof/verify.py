"""Static RE-005 comparison. Run at the repository root with Python 3."""
import hashlib
import re
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

NODE = Path("artifacts/node/115/hl-node")
SOURCE = Path("src/action-wire/tests/error_scalar_display.rs")
OBJ = Path("work/action12.o")
CASES = [
    ("nonce", "u64", 0x44dbf30, 0xec2aac, 0x64e0a98, 0x1689420),
    ("amount", "f64", 0x44dbe80, 0xec2a40, 0x64e0a78, 0x1688740),
    ("index", "u32", 0x46dd5e0, 0xef6a2c, 0x64e0270, 0x1688a20),
]
digest = hashlib.sha256(NODE.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3912 node #115", digest)
print(SOURCE, hashlib.sha256(SOURCE.read_bytes()).hexdigest())
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
OBJ.parent.mkdir(exist_ok=True)
cmd = rust + ["--crate-type", "lib", "-Copt-level=2", "--emit", "obj", str(SOURCE), "-o", str(OBJ)]
print(*cmd)
subprocess.run(cmd, check=True)
obj = ELFFile(OBJ.open("rb"))
node = ELFFile(NODE.open("rb"))
got = {slot: dest for slot, info, dest in struct.iter_unpack(
    "<QQq", node.get_section_by_name(".rela.dyn").data()) if info == 8}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(section, va, size):
    if isinstance(size, bool) or size <= 0:
        raise ValueError("read size must be positive: %r" % (size,))
    sec = node.get_section_by_name(section)
    start = va - sec["sh_addr"]
    assert 0 <= start <= sec["sh_size"] - size
    node.stream.seek(sec["sh_offset"] + start)
    return node.stream.read(size)


def body(va, fde, length):
    size, delta, rel, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - delta
    assert size >= 12 and cie == 0xca6ed8
    # zR CIE, signed PC-relative four-byte initial location.
    assert read(".eh_frame", cie + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
    assert fde + 8 + rel == va and span == length
    return read(".text", va, span)


caller = 0x46ef710
refs = {case[2]: [] for case in CASES}
for ins in md.disasm(body(caller, 0xef82cc, 14879), caller):
    if ins.mnemonic == "lea" and ins.operands[1].mem.base == X86_REG_RIP:
        target = ins.address + ins.size + ins.disp
        if target in refs:
            refs[target].append(hex(ins.address))
assert ins.address + ins.size == 0x46f312f


def symbol_name(sym):
    name = subprocess.check_output(["c++filt", sym.name], text=True).strip()
    return re.sub(r"core\[[0-9a-f]+\]", "core", name)


def place(name, ty, va, slot, dest, bindings):
    section = obj.get_section_by_name(".text." + name)
    raw = section.data()
    assert len(raw) == 54
    out = bytearray(raw)
    table = obj.get_section_by_name(".rela.text." + name)
    assert table["sh_info"] == obj.get_section_index(section.name)
    syms = obj.get_section(table["sh_link"])
    if bindings[slot] != dest or bindings[0x64df6f0] != 0x1680500:
        raise ValueError("incorrect GOT binding")
    expected = [(15, 9, slot), (34, 2, 0x43b857), (45, 9, 0x64df6f0)]
    assert table.num_relocations() == len(expected)
    for r, (off, kind, address) in zip(table.iter_relocations(), expected):
        assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4)
        sym = syms.get_symbol(r["r_info_sym"])
        if kind == 2:
            data = obj.get_section(sym["st_shndx"]).data()
            pos = sym["st_value"]
            assert data[pos:pos+2] == read(".rodata", address, 2) == b"\xc0\0"
        else:
            assert symbol_name(sym) == (f"<{ty} as core::fmt::Display>::fmt"
                                        if off == 15 else "core::fmt::write")
        struct.pack_into("<i", out, off, address + r["r_addend"] - (va + off))
    return raw, bytes(out)


total = 0
for name, ty, va, fde, slot, dest in CASES:
    target = body(va, fde, 54)
    raw, placed = place(name, ty, va, slot, dest, got)
    print(name, ty, hex(va), "FDE", hex(fde), "caller LEAs", *refs[va])
    assert refs[va]
    print("raw   ", raw.hex())
    print("placed", placed.hex())
    print("target", target.hex())
    instructions = list(md.disasm(target, va))
    assert [i.mnemonic for i in instructions] == (
        ["sub"] + ["mov"] * 6 + ["lea", "lea", "call", "add", "ret"])
    assert instructions[-1].address + 1 == va + len(target)
    for i in instructions:
        print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
    print("GOT", hex(slot), "->", hex(dest), "raw equal", sum(a == b for a,b in zip(raw,target)))
    assert placed == target
    total += len(target)
    # Corrupt the loaded argument register, then the formatter displacement.
    for offset in (6, 15):
        bad = bytearray(target)
        bad[offset] ^= 1
        assert placed != bad
    bad_got = dict(got)
    bad_got[slot] = got[0x64df6f0]
    try:
        place(name, ty, va, slot, dest, bad_got)
    except ValueError as error:
        print("redirected Display slot rejected", error)
    else:
        raise AssertionError("corrupt binding accepted")
    if name == "nonce":
        _, alternate = place(name, ty, va, 0x64df6c8, dest, got)
        assert alternate != target
        print("alternate u64 slot 0x64df6c8 rejected", alternate[15:19].hex())
print("placed equal", total, "/ 162 ; corrupt bodies rejected 6/6")
