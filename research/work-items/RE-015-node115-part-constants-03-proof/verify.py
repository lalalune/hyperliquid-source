"""Static node #115 scheduled initializer comparison. Run from repository root."""
import csv
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__, "elftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(section, va, size):
    sec = elf.get_section_by_name(section)
    offset = va - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    elf.stream.seek(sec["sh_offset"] + offset)
    return elf.stream.read(size)


def extent(start):
    with open("work/index/node-115-fde.tsv") as f:
        row = next(r for r in csv.DictReader(f, delimiter="\t")
                   if int(r["start_va"], 16) == start)
    va = int(row["fde_va"], 16)
    size, back, delta, length = struct.unpack("<IIiI", read(".eh_frame", va, 16))
    assert va + 8 + delta == start and start + length == int(row["end_va"], 16)
    assert va + 4 - back == int(row["cie_va"], 16)
    print(f"FDE {va:#x} [{start:#x},{start+length:#x})")
    return length, read(".eh_frame", va, size + 4)


def decode(start):
    size, fde = extent(start)
    body = read(".text", start, size)
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    return body, ins, fde


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(i, mnemonic):
    show(i)
    assert i.mnemonic == mnemonic and i.operands[-1].mem.base == X86_REG_RIP
    return i.address + i.size + i.disp


# Resolve all placements before reading the compared code.
poll = decode(0x15ed290)[1]
scalar = rip(poll[0x15ed4bd], "movq")
constructor = rip(poll[0x15ed4ca], "call")
copy = rip(poll[0x15ed4fa], "call")
rela = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(rela["sh_link"])
relative = {}
for r in rela.iter_relocations():
    if r["r_info_type"] == 8:
        relative[r["r_offset"]] = r["r_addend"]
    if r["r_offset"] == copy:
        assert r["r_info_type"] == 6 and symbols.get_symbol(r["r_info_sym"]).name == "memcpy"
        memcpy = r["r_offset"]
assert memcpy == copy and relative[constructor] == 0x1548bb0
base = relative[0x64f0428]
assert base == 0x15d86b0
print(f"RELATIVE cell 0x64f0428 -> {base:#x}, constructor {constructor:#x} -> "
      f"{relative[constructor]:#x}, GLOB_DAT {copy:#x} -> memcpy")
ctor = decode(relative[constructor])[1]
selector = relative[rip(ctor[0x1548cb6], "call")]
assert selector == 0x15474d0
for addr in (0x1548cbc, 0x1548cc2, 0x1548dd2, 0x1548ddb):
    show(ctor[addr])
sel = decode(selector)[1]
table = rip(sel[0x15474e7], "lea")
show(sel[0x15474ee])
assert table == 0x4671d0
factors = struct.unpack("<79d", read(".rodata", table, 632))
assert factors.count(1.) == 18 and factors.count(5.) == 61
ro = elf.get_section_by_name(".rodata")
data = ro.data()
label = b"tokio_spawn_forever_scheduled"
assert data.count(label) == 1
name = ro["sh_addr"] + data.index(label)
initial = read(".rodata", scalar, 8)
assert initial == struct.pack("<d", 0.1)
print("0.1 candidates", data.count(initial), "peer selects", hex(scalar))

with tempfile.TemporaryDirectory(dir="work") as temp:
    out = Path(temp)
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    lib = out / "libnode115_scheduled_factor.rlib"
    subprocess.run(rust + ["--crate-name=node115_scheduled_factor", "--crate-type=rlib",
                           "src/node115-scheduled-factor/src/lib.rs", "-o", lib], check=True)
    rust += ["--extern", f"node115_scheduled_factor={lib}"]
    subprocess.run(rust + [packet / "values.rs", "-o", out / "values"], check=True)
    values = subprocess.check_output([out / "values"], text=True).splitlines()
    assert len(values) == 79
    for line, factor in zip(values, factors):
        state, setting, bits = (int(x, 16) for x in line.split())
        assert (state, setting) == (0, 0x4008000000000000)
        assert struct.pack("<Q", bits) == struct.pack("<d", 0.1 * factor)
    print("79 projected cells agree, tags 79 and usize::MAX outside model")
    subprocess.run(rust + ["--crate-type=lib", "--emit=obj", packet / "probe.rs",
                           "-o", out / "probe.o"], check=True)
    obj = ELFFile((out / "probe.o").open("rb"))
    code = obj.get_section_by_name(".text.scheduled").data()
    print("object", code.hex())
    rel = obj.get_section_by_name(".rela.text.scheduled")
    syms = obj.get_section(rel["sh_link"])
    fields = {}
    for r in rel.iter_relocations():
        pos, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        sym = syms.get_symbol(r["r_info_sym"])
        if kind == 2:
            sec = obj.get_section(sym["st_shndx"])
            literal = sec.data()[sym["st_value"]:]
            dest = {label: name, initial: scalar}[literal]
            symbol = sym.name or sec.name
        else:
            assert kind == 9
            symbol = sym.name
            dest = {"construct": constructor, "memcpy": copy}[symbol]
        print(f"+{pos:#x} R_X86_64_{'PC32' if kind == 2 else 'GOTPCREL'} "
              f"{symbol} {add} -> {dest:#x}")
        assert add == -4 and code[pos:pos+4] == bytes(4)
        fields[pos] = dest + add - (base + pos)
    assert len(fields) == 4
    unwind = obj.get_section_by_name(".eh_frame").data()
    urel, = obj.get_section_by_name(".rela.eh_frame").iter_relocations()
    assert (urel["r_offset"], urel["r_info_type"], urel["r_addend"]) == (32, 2, 0)
    assert obj.get_section(syms.get_symbol(urel["r_info_sym"])["st_shndx"]).name == ".text.scheduled"
    print("object .eh_frame", unwind.hex(), "+0x20 R_X86_64_PC32 .text.scheduled +0")

body, instructions, frame = decode(base)
print("target", body.hex())
for i in instructions.values():
    show(i)
assert [i.address-base for i in instructions.values() if i.group(capstone.CS_GRP_CALL)] == [46, 94]
assert not any(i.group(capstone.CS_GRP_JUMP) for i in instructions.values())
assert instructions[base+113].mnemonic == "ret"
assert len(code) == len(body) == 114
print("before placement unequal offsets", [n for n in range(114) if body[n] != code[n]])


def differences(candidate, displacements):
    # Evaluate ELF equations directly. Neither code buffer is rewritten.
    cursor = 0
    diff = []
    for pos, delta in sorted(displacements.items()):
        assert cursor <= pos <= len(code)-4
        diff.extend(n for n in range(cursor, pos) if candidate[n] != code[n])
        if struct.unpack_from("<i", candidate, pos)[0] != delta:
            diff.append(pos)
        cursor = pos + 4
    return diff + [n for n in range(cursor, len(code)) if candidate[n] != code[n]]


assert differences(body, fields) == []
print("98 unchanged bytes + 4/4 checked disp32 fields = 114/114, no masks")
corrupt = bytearray(body)
corrupt[0x45] ^= 8
assert differences(corrupt, fields) == [0x45]
other = ro["sh_addr"] + data.index(initial)
assert other != scalar
wrong = fields.copy()
wrong[0x1d] += other - scalar
assert differences(body, wrong) == [0x1d]
print("REJECT corrupted setting +0x45 and alternate scalar placement", hex(other))
print("target FDE", frame.hex())
assert unwind[:24] == read(".eh_frame", 0xca6ed8, 24)
assert len(frame) == 44 and len(unwind) == 72
assert unwind[36:68] == frame[12:] and unwind[68:] == bytes(4)
print("CIE 24/24, FDE range + augmentation + CFA program 32/32, object 4 extra NOPs")
