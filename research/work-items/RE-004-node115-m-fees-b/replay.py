"""Offline scaler location comparison. MIT."""
import hashlib
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = hashlib.file_digest(node.open("rb"), "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", digest)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(e, va, n):
    off, = e.address_offsets(va, n)
    e.stream.seek(off)
    data = e.stream.read(n)
    assert len(data) == n
    return data


def rip(i):
    m = i.operands[-1].mem
    assert m.base == X86_REG_RIP
    return i.address + i.size + m.disp


def relocations(e):
    table = {}
    for offset, info, addend in struct.iter_unpack("<QQq", e.get_section_by_name(".rela.dyn").data()):
        if info == 8:
            assert offset not in table
            table[offset] = addend
    return table


def symbol(e, key):
    s, = (s for s in e.get_section_by_name(".symtab").iter_symbols() if key in s.name)
    return s["st_value"], s["st_size"]


def object_data(e):
    text, = (s for s in e.iter_sections() if s.name.startswith(".rela.text.") and "10scale_x100" in s.name)

    def resolve(section, r, kind, bias):
        assert r["r_info_type"] == kind and r["r_addend"] == bias
        return e.get_section(section["sh_link"]).get_symbol(r["r_info_sym"])

    refs = list(text.iter_relocations())
    for j in range(3):
        a, b = refs[2*j:2*j+2]
        assert (a["r_offset"], b["r_offset"]) == (275+15*j, 281+15*j)
        assert a["r_info_sym"] == refs[0]["r_info_sym"]
        loc = e.get_section(resolve(text, a, 2, -4)["st_shndx"])
        assert "6option13unwrap_failed" in resolve(text, b, 9, -4).name
    rsec = e.get_section_by_name(".rela"+loc.name)
    r, = rsec.iter_relocations()
    assert r["r_offset"] == 0 and loc.data()[:8] == bytes(8)
    path = e.get_section(resolve(rsec, r, 1, 0)["st_shndx"]).data()
    tail = loc.data()[8:]
    n, line, col = struct.unpack("<QII", tail)
    assert (n, line, col) == (22, 45, 42) and path[n] == 0
    print("ET_REL PC32", [hex(r["r_offset"]) for r in refs[:6:2]], "ABS64 +0", tail.hex(), path[:n])
    return tail, path[:n]


def inspect(e, rel, body, helper, expected):
    start, size = body
    ins = list(md.disasm(read(e, start, size), start))
    assert sum(i.size for i in ins) == size
    pairs = [(i, j) for i, j in zip(ins, ins[1:]) if i.mnemonic == "lea"
             and i.op_str.startswith("rdi, [rip") and j.mnemonic == "call"]
    assert len(pairs) == 3
    loc, = {rip(i) for i, _ in pairs}
    got, = {rip(j) for _, j in pairs}
    assert rel[got] == helper[0] and helper[1] == 25
    h = list(md.disasm(read(e, *helper), helper[0]))
    assert [i.mnemonic for i in h] == ["push", "mov", "mov", "lea", "mov", "call"]
    msg = read(e, rip(h[3]), h[4].operands[1].imm)
    assert msg == b"called `Option::unwrap()` on a `None` value"
    print("body", hex(start), size, "lea", [hex(i.address) for i, _ in pairs],
          "GOT", hex(got), hex(rel[got]), "message", hex(rip(h[3])), msg)
    print("Location", hex(loc), read(e, loc, 24).hex(), "RELATIVE", hex(rel[loc]),
          read(e, rel[loc], 22))
    assert read(e, loc, 8) == bytes(8)
    assert match(read(e, loc, 24), read(e, rel[loc], 22), expected)
    return loc, got


def match(record, path, expected):
    return (record[8:], path) == expected


with TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp).resolve()
    subprocess.run(["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "--emit=obj,link",
                    "--out-dir", out, "l1/src/fees/compute.rs"], cwd=here, check=True)
    expected = object_data(ELFFile((out/"compute.o").open("rb")))
    build = ELFFile((out/"compute").open("rb"))
    inspect(build, relocations(build), symbol(build, "10scale_x100"),
            symbol(build, "6option13unwrap_failed"), expected)

target = ELFFile(node.open("rb"))
rel = relocations(target)
bounds = {}
for line in Path("work/index/node-115-fde.tsv").open():
    if line.startswith(("0x46a6860\t", "0x1680c10\t")):
        a, b, size, section, *_ = line.split()
        assert section == ".text" and int(b, 16)-int(a, 16) == int(size)
        bounds[int(a, 16)] = (int(a, 16), int(size))
assert bounds[0x46a6860][1] == 367
loc, got = inspect(target, rel, bounds[0x46a6860], bounds[0x1680c10], expected)
assert (loc, rel[loc], got) == (0x6493610, 0x444209, 0x64df830)
record = read(target, loc, 24)
path = read(target, rel[loc], 22)
for at, ptr in [(loc+24, rel[loc+24]), (loc, rel[loc+24]), (loc, rel[loc]+1)]:
    assert not match(read(target, at, 24), read(target, ptr, 22), expected)
    print("rejected", hex(at), hex(ptr))
for i in range(38):
    bad = bytearray(record + path)
    bad[8+i] ^= 1
    assert not match(bad[:24], bad[24:], expected)
print("38 single-byte mutations rejected")
