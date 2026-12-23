"""Check both conversion branches and the successful iterator copy path."""
from hashlib import sha256
import sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
import book_insert_ring_115 as b

image = b.load_image()
print(b.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = {}
targets = {}
for lo, hi, spans in [
    (0x4de02d0, 0x4de0535, [(0x4de02e1, 0x4de0378), (0x4de03ed, 0x4de04c6)]),
    (0x518e690, 0x518f039, [(0x518e9c8, 0x518ebdc)]),
    (0x4da8860, 0x4da8a00, [(0x4da8860, 0x4da8908)]),
    (0x5ba3a60, 0x5ba3ce1, [(0x5ba3a60, 0x5ba3c08)]),
    (0x51da3a0, 0x51da74a, [(0x51da3a0, 0x51da446), (0x51da4f0, 0x51da5f5),
                            (0x51da641, 0x51da68a)]),
]:
    assert image.exact_fde(lo) == (lo, hi)
    off = image.offset(lo)
    raw = image.blob[off:off+hi-lo]
    targets[lo] = raw
    print("FDE", hex(lo), hex(hi), hex(off), sha256(raw).hexdigest())
    decoded = list(md.disasm(raw, lo))
    assert sum(i.size for i in decoded) == len(raw)
    for i in decoded:
        ops[i.address] = i
        if any(a <= i.address < z for a,z in spans):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

for site, mnemonic, dest in [
    (0x4de02f3, "call", 0x51d7c30), (0x4de0316, "ja", 0x4de04c2),
    (0x4de040e, "call", 0x5ba3a60), (0x518e9c8, "call", 0x4de02d0),
    (0x518e9d1, "jne", 0x518e870), (0x518e9fd, "jne", 0x518ea9c),
    (0x518ea6b, "call", 0x5ba3a60), (0x518ebc4, "ja", 0x518e870),
    (0x518ebd2, "call", 0x4da8860), (0x518ebd7, "jmp", 0x518e9e0),
    (0x4da888b, "call", 0x4d366c0), (0x5ba3b76, "call", 0x51da3a0),
    (0x5ba3bd6, "call", 0x51da3a0),
]:
    i = ops[site]
    assert i.mnemonic == mnemonic and i.operands[0].imm == dest

for address, expected in [(0x4de0312, 31), (0x518e9ee, 32), (0x5ba3bb3, 24)]:
    i = ops[address]
    assert i.mnemonic == ("add" if expected == 24 else "cmp")
    assert i.operands[1].imm == expected
    corrupted = bytearray(i.bytes)
    corrupted[-1] ^= 1
    bad, = md.disasm(corrupted, address)
    assert bad.operands[1].imm != expected
    print("rejected", hex(address), corrupted.hex(), bad.mnemonic, bad.op_str)

obj = ELFFile(open(Path(sys.argv[1])/"1.o", "rb"))
for name, va in [("collect_rows", 0x5ba3a60), ("dying_next", 0x51da3a0)]:
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and name in s.name]
    compiled = obj.get_section(sym["st_shndx"]).data()
    assert sym["st_size"] == len(compiled) != len(targets[va])
    print("extent mismatch", sym.name, len(compiled), sha256(compiled).hexdigest(),
          hex(va), len(targets[va]))
