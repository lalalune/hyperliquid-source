"""Place the wide iterator from the independently linked narrow peer."""
from pathlib import Path
import hashlib
import subprocess
import sys

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
print(sys.version, elftools.__version__)
sha = lambda b: hashlib.sha256(b).hexdigest()
binary = Path("artifacts/node/115/hl-node")
digest = sha(binary.read_bytes())
print("RE-008 #115", digest)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(binary.open("rb"))


def read(va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)


def ref(pc, op):
    code = read(pc, len(op)+4)
    assert code.startswith(op)
    addr = pc+len(code)+int.from_bytes(code[-4:], "little", signed=True)
    print(hex(pc), code.hex(), hex(addr))
    return addr


base = 0x238a120
frames = subprocess.check_output(["readelf", "-wf", binary])
for a, b in [(base, base+538), (0x2387b20, 0x2387d36), (0x22bdfa0, 0x22be439)]:
    pin = f"pc={a:016x}..{b:016x}".encode()
    assert frames.count(pin) == 1
    print(pin.decode(), sha(read(a, b-a)))
del frames
for pc in [0x22be04d, 0x22be243]:
    assert ref(pc, b"\xe8") == base
dyn = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
       if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
lea = bytes.fromhex("488d3d")
call = bytes.fromhex("ff15")
peer = [ref(0x2387d18, lea), ref(0x2387d1f, call), ref(0x2387d27, lea), ref(0x2387d2e, call)]
assert peer[1] == peer[3] and dyn[peer[1]] == 0x1680c10
root = Path("work/wide115")
(a,), (b,) = [list((root / x).glob("keys.keys.*rcgu.o")) for x in "ab"]
assert a.read_bytes() == b.read_bytes()
print("two identical CGUs", sha(a.read_bytes()))
obj = ELFFile(a.open("rb"))
sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
        "btree..map..Iter" in s.name and "4next17" in s.name]
raw = sec.data()
print(sec.name, len(raw), sha(raw), raw.hex())
truth = read(base, 538)
assert len(raw) == len(truth)
rs = obj.get_section_by_name(".rela"+sec.name)
assert rs.num_relocations() == 4
out = bytearray(raw)
for r, addr, kind in zip(rs.iter_relocations(), peer, [2, 9, 2, 9]):
    i = r["r_offset"]
    sym = obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
    assert r["r_info_type"] == kind and r["r_addend"] == -4 and raw[i:i+4] == bytes(4)
    if kind == 2:
        loc = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and loc.data() == read(addr, 24)
        reloc = obj.get_section_by_name(".rela"+loc.name)
        ptr, = reloc.iter_relocations()
        assert (ptr["r_info_type"], ptr["r_offset"]) == (1, 0)
        name = obj.get_section(reloc["sh_link"]).get_symbol(ptr["r_info_sym"])
        off = name["st_value"]+ptr["r_addend"]
        n = int.from_bytes(loc.data()[8:16], "little")
        path = obj.get_section(name["st_shndx"]).data()[off:off+n]
        assert path.endswith(b"/btree/navigate.rs") and read(dyn[addr], n) == path
        print(loc.data().hex(), hex(dyn[addr]), path.decode())
    else:
        assert "unwrap_failed" in sym.name
    print(i, kind, sym.name, hex(addr), hex(dyn[addr]))
    out[i:i+4] = (addr-4-base-i).to_bytes(4, "little", signed=True)
print("raw equal", sum(x == y for x, y in zip(raw, truth)), "of", len(raw))
assert out == truth
print("placed equal", len(out), sha(out), out.hex())
prior = Path("research/work-items/RE-002-node115-sysroot-imports-link/linked-code.bin")
old = prior.read_bytes()[270894:270894+538]
diff = [i for i in range(538) if old[i] != truth[i]]
print("previous", sha(old), "differences", diff)
assert diff and set(diff) <= set(range(511,515)) | set(range(526,530))
for i in range(len(out)):
    bad = out.copy()
    bad[i] ^= 1
    assert bad != truth
assert read(peer[0],24) != read(peer[2],24)
print("538 one-bit controls rejected, distinct location records")
(root/"238a120.placed").write_bytes(out)
