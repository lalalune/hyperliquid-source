"""Check map insertion from both append owners."""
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
    (0x5911890,0x5911b27,[(0x5911a4f,0x5911a80)]),
    (0x5911b30,0x5911dc7,[(0x5911cef,0x5911d20)]),
    (0x4dbe910,0x4dbedcf,[(0x4dbe910,0x4dbed59)]),
    (0x57ef760,0x57ef85d,[(0x57ef760,0x57ef844)]),
    (0x5167840,0x51679dd,[(0x5167840,0x5167928)]),
    (0x51edf20,0x51ee042,[(0x51edf20,0x51ee01e)]),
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
    (0x5911a67,"call",0x4dbe910),(0x5911d07,"call",0x4dbe910),
    (0x4dbe959,"jne",0x4dbea8f),(0x4dbe9e4,"call",0x5ba3a60),
    (0x4dbeab0,"call",0x57fa600),(0x4dbeaca,"je",0x4dbeb5f),
    (0x4dbeb05,"call",0x5167840),(0x4dbeb9f,"call",0x57ef760),
    (0x4dbecc6,"je",0x4dbebfa),(0x4dbed1f,"call",0x51edf20),
    (0x57ef7a0,"jae",0x57ef7e9),(0x57ef7d1,"call",0x5817e50),
    (0x57ef802,"call",0x5817e50),(0x51edf70,"call",0x4c5c0a0),
    (0x5167910,"call",0x4cba080),
]:
    i = ops[site]
    assert i.mnemonic == mnemonic and i.operands[0].imm == dest

assert ops[0x4dbe951].mnemonic == "setb"
assert ops[0x4dbeac3].mnemonic in ("setae","setnb")
for address, expected in [(0x4dbe94d,32),(0x4dbeabf,64)]:
    i = ops[address]
    assert i.mnemonic == ("add" if expected == 24 else "cmp")
    assert i.operands[1].imm == expected
    corrupted = bytearray(i.bytes)
    corrupted[-1] ^= 1
    bad, = md.disasm(corrupted, address)
    assert bad.operands[1].imm != expected
    print("rejected", hex(address), corrupted.hex(), bad.mnemonic, bad.op_str)

obj = ELFFile(open(Path(sys.argv[1])/"1.o", "rb"))
for name, va in [("Levels6insert", 0x4dbe910)]:
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and name in s.name]
    compiled = obj.get_section(sym["st_shndx"]).data()
    assert sym["st_size"] == len(compiled) != len(targets[va])
    print("extent mismatch", sym.name, len(compiled), sha256(compiled).hexdigest(),
          hex(va), len(targets[va]))
