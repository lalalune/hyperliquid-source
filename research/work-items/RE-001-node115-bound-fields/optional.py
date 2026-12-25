"""Tie the final field of the 344-byte row to the annotation setter's cleanup."""
from elftools.elf.elffile import ELFFile
from pathlib import Path
import struct
import sys
from rebuild import Target, a, sha, refs, compare, uw, ROOTS

OPTION, VALUE = 0x3d115f0, 0x3d0bff0
t = Target()
assert __debug__ and sha(t.data) == a.SHA
print("node #115", a.SHA)
image = uw.Image(t.data)
row = ROOTS["0x3d1d470"]
assert row["fields"][-1][:5] == [128, "0x64785d0", 112, 8, hex(OPTION)]
assert t.relative[0x64785d0] == OPTION and t.relative[0x647a640] == 0x3d1d470
assert t.relative[0x64df4a0] == 0x635de30
setter = 0x3c4a260
calls = [i.address for i, dest in refs(t, setter, t.body(setter)).values() if dest == VALUE]
assert sorted(calls) == [0x3c4a51a, 0x3c4a543, 0x3c4a572]
print("setter", sha(t.body(setter)), *map(hex, sorted(calls)))
out = Path(sys.argv[1])
lib = ELFFile((out / "liboptional.so").open("rb"))
text = lib.get_section_by_name(".text")
symbols = list(lib.get_section_by_name(".symtab").iter_symbols())


def read(pc, length):
    off = pc - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - length
    return text.data()[off:off+length]


def pointer(name):
    sym, = [s for s in symbols if s.name == name]
    pc = sym["st_value"]
    b = read(pc, sym["st_size"])
    assert b[:3] == bytes.fromhex("488d05") and b[7:] == b"\xc3"
    return pc + 7 + struct.unpack_from("<i", b, 3)[0]


linked = {OPTION: pointer("optional"), VALUE: pointer("inner")}
assert linked[OPTION]+11+struct.unpack("<i", read(linked[OPTION]+7, 4))[0] == linked[VALUE]
files = [f for f in out.glob("optional.optional.*.rcgu.o") if b"Option$LT$optional..token..Annotation" in f.read_bytes()]
obj, = files
elf = uw.Object(obj.read_bytes())
found = {}
for names, sec, pos, n in elf.functions():
    for name in names:
        if "drop_in_place" in name and "optional..token..Annotation" in name:
            va = OPTION if "Option$LT$" in name else VALUE
            assert va not in found
            found[va] = (sec, pos, n)
assert set(found) == {OPTION, VALUE}
for va in [OPTION, VALUE]:
    sec, pos, n = found[va]
    code = elf.body(sec, pos, n)[0]
    native = t.body(va)
    assert n == len(native)
    edges = refs(t, va, native)
    fields = [(k-pos, *field) for k, field in sorted(elf.relocations(sec).items()) if pos <= k < pos+n]
    assert [k for k, *_ in fields] == ([7] if va == OPTION else [28, 49, 75, 99, 175])
    placed = bytearray(code)
    rows = []
    for k, kind, sym, add in fields:
        i, dest = edges[k]
        if va == OPTION:
            assert kind == 4 and dest == VALUE and i.mnemonic == "jno"
            assert elf.syms[sym][2:4] == found[VALUE][:2]
        else:
            assert kind == 9 and elf.symbol(sym) == "_rjem_sdallocx" and dest == 0x64df4a0
        assert add == -4 and not any(code[k:k+4])
        struct.pack_into("<i", placed, k, dest-va-k+add)
        rows.append(dict(offset=k, width=4, kind=kind, addend=add))
        print(hex(va), k, kind, add, hex(dest))
    assert placed == native
    assert not compare(code, bytes([native[0]^1])+native[1:], rows)["relocation_qualified"]
    result = compare(code, native, rows)
    assert result["relocation_qualified"]
    peers = [v for v, f in t.fdes.items() if f["end"]-v == n and
             compare(code, t.body(v), rows)["relocation_qualified"]]
    matches = [v for v in peers if all(refs(t, v, t.body(v))[k][1] == edges[k][1]
                                   for k, *_ in fields)]
    print("same destinations", *map(hex, matches))
    assert va in matches and len(matches) == (1 if va == OPTION else 24)
    if va == VALUE:
        other = next(v for v in matches if v != va)
        corrupted = bytearray(t.body(OPTION))
        struct.pack_into("<i", corrupted, 7, other - OPTION - 11)
        assert refs(t, OPTION, corrupted)[7][1] != VALUE
    here = linked[va]
    assert compare(code, read(here, n), rows)["relocation_qualified"]
    assert any(s["st_value"] == here and s["st_size"] == n and "drop_in_place" in s.name for s in symbols)
    gaps = uw.differences(elf.frame(sec, pos), image.frame(va))
    assert not gaps
    print(hex(va), hex(va+n), result["raw_equal_bytes"], result["non_relocation_bytes"],
          len(peers), gaps, sha(native), code.hex())
