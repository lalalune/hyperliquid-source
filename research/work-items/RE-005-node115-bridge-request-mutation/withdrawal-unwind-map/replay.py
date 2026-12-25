"""Static #115 withdrawal exception metadata comparison."""
import struct
import sys
import tempfile
import subprocess
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(root / "research/work-items/RE-011-node115-bridge-identity-batch-1"))
import verify as batch

if not __debug__:
    raise RuntimeError("assertions required")

wrapper, _ = batch.target()
print("RE-005 #3917 #115", batch.SHA, sys.version.split()[0], elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), batch.FLAGS)
elf = ELFFile(open(root / "artifacts/node/115/hl-node", "rb"))


def read(va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def refs(obj, name):
    rel = obj.get_section_by_name(".rela" + name)
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield (r["r_offset"], sym.name or obj.get_section(sym["st_shndx"]).name,
               r["r_info_type"], r["r_addend"])


def routes(table):
    assert table[:4] == bytes.fromhex("ff9b2101")
    pos = 5

    def uleb():
        nonlocal pos
        value = shift = 0
        while True:
            b = table[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    end = pos + table[4]
    rows = []
    while pos < end:
        start, length, pad, action = [uleb() for _ in range(4)]
        rows.append((start, start + length, pad, action))
    assert pos == end and table[end:] == bytes.fromhex("7f00000000000000")
    assert rows == [(0, 250, 0, 0), (250, 287, 376, 0), (287, 379, 0, 0),
                    (379, 389, 397, 1), (389, 403, 0, 0)]
    return rows


CIE, FDE, LSDA = 0x103D604, 0x12A6FDC, 0x33C1E8
slots = [r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_info_type"] == 8 and r["r_offset"] == 0x64efa28]
assert slots == [0x5cad7b0]
print("personality", hex(0x64efa28), hex(slots[0]))
for va, n in [(CIE, 32), (FDE, 60), (LSDA, 40), (batch.START, 403)]:
    print(hex(va), read(va, n).hex())


def check(obj, fault=None):
    frames = obj.get_section_by_name(".eh_frame").data()
    cie = bytearray(frames[0x138:0x158])
    fde = bytearray(frames[0x158:])
    name = ".gcc_except_table.withdraw"
    table = bytearray(obj.get_section_by_name(name).data())
    assert [r for r in refs(obj, ".eh_frame") if r[0] >= 0x138] == [
        (0x14b, "DW.ref.rust_eh_personality", 2, 0),
        (0x160, ".text.withdraw", 2, 0), (0x169, name, 2, 0)]
    assert list(refs(obj, ".data.DW.ref.rust_eh_personality")) == [(0, "rust_eh_personality", 1, 0)]
    assert obj.get_section_by_name(".rela" + name) is None
    if not fault:
        print("object", cie.hex(), fde.hex(), table.hex())
    if fault == "landing":
        table[13] ^= 1
    if fault == "action":
        table[25] ^= 1
    rows = routes(table)
    assert table == read(LSDA, 40)
    assert len(fde) == 64 and fde[:8] == struct.pack("<II", 60, 36) and not any(fde[60:])
    del fde[60:]
    struct.pack_into("<i", cie, 19, 0x64efa28 - CIE - 19)
    struct.pack_into("<IIi", fde, 0, 56, FDE + 4 - CIE, batch.START - FDE - 8)
    struct.pack_into("<i", fde, 17, LSDA - FDE - 17 + (fault == "pointer"))
    if fault == "cfa":
        fde[24] ^= 1
    assert cie == read(CIE, 32) and fde == read(FDE, 60)
    if not fault:
        for a, b, pad, action in rows:
            print(hex(batch.START+a), hex(batch.START+b), hex(batch.START+pad) if pad else "-", action)


with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    for i in range(2):
        path = Path(tmp) / str(i)
        body, rows = batch.build(path, wrapper)
        batch.check_destinations(wrapper, rows)
        assert batch.compare(body, wrapper, rows)["relocation_qualified"]
        with open(path / "probe.o", "rb") as f:
            obj = ELFFile(f)
            check(obj)
            for fault in ("landing", "action", "pointer", "cfa"):
                try:
                    check(obj, fault)
                except AssertionError:
                    print("rejected", fault)
                else:
                    raise ValueError(fault)
            print(i, "LSDA raw 40/40, CIE+FDE placed 92/92")
