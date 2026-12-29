"""RE-011 #3922. Resolve the two remaining RPC block cleanup callees."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import runpy
import struct

from elftools.elf.elffile import ELFFile

base = Path(__file__).parent.parent / "rpc-block-release"
with redirect_stdout(io.StringIO()) as output:
    old = runpy.run_path(str(base / "replay.py"))
assert output.getvalue() == (base / "offline.log").read_text(encoding="utf-8")
lib = old["lib"]
get = lib["get"]
print("RE-011 #3922 node115", lib["pin"], "verified CGU16 baseline")
path, = Path("work/i3922/tree").glob("cleanup.cleanup.*-cgu.1.rcgu.o")
obj = ELFFile(io.BytesIO(path.read_bytes()))
old["units"][1] = obj
print("CGU2", path.name)
for slot, to in [(0x64df4a0, 0x635de30), (0x64df830, 0x1680c10)]:
    lib["relative"](slot, to)


def location(name, addr, line, column):
    sec = obj.get_section_by_name(name)
    assert sec.data_size == 24
    rel = obj.get_section_by_name(".rela" + name)
    ptr, = rel.iter_relocations()
    assert (ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0)
    sym = obj.get_section(rel["sh_link"]).get_symbol(ptr["r_info_sym"])
    assert sym["st_value"] == 0
    source = obj.get_section(sym["st_shndx"]).data().split(b"\0", 1)[0]
    assert source.endswith(b"/library/alloc/src/collections/btree/navigate.rs")
    assert source == get(0x43a956, 95)
    lib["relative"](addr, 0x43a956)
    assert sec.data() == get(addr, 24) == struct.pack("<QQII", 0, 95, line, column)
    assert sec.data() != struct.pack("<QQII", 0, 95, line + 1, column)
    print(name, hex(addr), sec.data().hex(), source, line, column)


for key, token, va, size, offsets, sites in [
    ("iterator", "dying_next", 0x51dda90, 938, [229, 298, 499, 904, 911, 917, 926, 932],
     [0x57e2836, 0x57e2876, 0x57e1df6, 0x4df8086, 0x4df8176, 0x4df81b6]),
    ("tree", "BTreeMap", 0x524e570, 849, [51, 694, 785, 828, 835, 841],
     [0x57e1e26, 0x57dacbf, 0x4df80a3, 0x4dee0cf]),
]:
    for pc in sites:
        ins, = lib["cs"].disasm(get(pc, 5), pc)
        assert ins.mnemonic in ("jmp", "call") and int(ins.op_str, 16) == va
        print(hex(pc), ins.bytes.hex(), ins.mnemonic, hex(va))
    _, before, rels = old[key]
    excluded = {i for off, *_ in rels for i in range(off, off+4)}
    diff = {i for i, (x, y) in enumerate(zip(before, get(va, size))) if x != y}
    print(key, "CGU16 raw", size-len(diff), "outside fields unequal", len(diff-excluded))
    name, raw, edges = old["extract"](1, token, size)
    assert [e[0] for e in edges] == offsets
    expected = []
    for i, (off, _, symbol, _) in enumerate(edges):
        if i < 4:
            assert symbol == "_rjem_sdallocx"
            kind, dest = 9, 0x64df4a0
        elif i % 2:
            assert symbol == "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
            kind, dest = 9, 0x64df830
        else:
            kind = 2
            dest, line, col = (0x64a36e8, 600, 48) if i == 4 else (0x64a37a8, 198, 39)
            location(symbol, dest, line, col)
        expected.append((off, kind, symbol, -4, dest))
    lib["compare"]((raw, edges), va, va+size, expected)
    print(key, "CGU2 outside fields unequal 0")
