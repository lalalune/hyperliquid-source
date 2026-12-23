"""Retain a negative extent comparison on the sole overlapping std lead."""
from pathlib import Path
import hashlib
import sys
import struct

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from replay import SHA

if not __debug__ or len(sys.argv) != 2:
    raise SystemExit("usage: python3 -B tls_check.py TLS_OBJECT_DIRECTORY")
a, b = 0x4752e40, 0x4752f69
with open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    elf = ELFFile(f)
    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)
    n, cie, disp, length = struct.unpack("<IIiI", read(0xefe020, 16))
    assert 0xefe028 + disp == a and length == b-a
    target = read(a, length)
    assert read(0x6495758, 32) == bytes(32)
    assert any(k == 0x6495758 and t == 8 and v == 0x450150 for k, t, v in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()))
    assert read(0x450150, 16) == b"\xff"*16
    links = {0x4752f0e: 0x47426e0, 0x4752f1c: 0x4752fe0, 0x4752f26: 0x64e0510,
             0x4752f3f: 0x4752de0, 0x4752ff1: 0x47426e0}
    print("Linux x86-64 #115", SHA)
    print(hex(a), length, hashlib.sha256(target).hexdigest())
    for va, dst in links.items():
        ins = next(Cs(CS_ARCH_X86, CS_MODE_64).disasm(read(va, 12), va))
        assert ins.mnemonic in ("lea", "call")
        assert va + ins.size + struct.unpack("<i", ins.bytes[-4:])[0] == dst
        print(hex(va), ins.bytes.hex(), "->", hex(dst))
candidates = []
for path in sorted(Path(sys.argv[1]).glob("tls2.tls2.*.rcgu.o")):
    with path.open("rb") as f:
        obj = ELFFile(f)
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if "get_or_init_slow" in s.name and s["st_size"] > 100:
                data = obj.get_section(s["st_shndx"]).data()
                assert len(data) == s["st_size"]
                candidates.append(data)
                print(s.name, len(data), hashlib.sha256(data).hexdigest())
assert len(candidates) == 1
assert len(candidates[0]) == 307 and length == 297
print("Extent mismatch, no aligned-byte comparison or masks")
