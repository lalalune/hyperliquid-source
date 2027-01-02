"""Follow the actual bridge insert -> grow -> grow_one object references."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import check_output, check_call
from io import BytesIO
from struct import pack
import hashlib
import sys
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917", digest, sys.version.split()[0], elftools.__version__, flush=True)
for cmd in ["rustc", "ar", "readelf"]:
    print(check_output([cmd,"--version"], text=True).splitlines()[0])
target = ELFFile(BytesIO(data))
frames = check_output(["readelf","-wf",node])
for start, end in [(0x43bc210,0x43bc274),(0x43bd550,0x43bd639)]:
    entry = f"pc={start:016x}..{end:016x}"
    assert frames.count(entry.encode()) == 1
    print(entry)
    offset, = target.address_offsets(start, end-start)
    print(hex(start), data[offset:offset+end-start].hex())
del frames
dynamic = check_output(["readelf","-Wr",node], text=True).splitlines()
for addr, value in [(0x64eaea8,0x455f840),(0x64e6730,0x43bc210),(0x64df498,0x141e264)]:
    row, = [r for r in dynamic if r.startswith(f"{addr:016x} ")]
    assert "R_X86_64_RELATIVE" in row and row.endswith(f" {value:x}")
    print(row)


def build():
    with TemporaryDirectory(dir="work") as tmp:
        check_call(["rustc","--edition=2024","-O","--crate-type=rlib",
                    "-Ccodegen-units=16","-Cllvm-args=-inline-threshold=100",here/"growth.rs"], cwd=tmp)
        check_call(["ar","x","libgrowth.rlib"], cwd=tmp)
        return {p.name:p.read_bytes() for p in sorted(Path(tmp).glob("*.rcgu.o"))}


objects = build()
assert objects and objects == build()
units = [ELFFile(BytesIO(b)) for b in objects.values()]
sections = [(u,s) for u in units for s in u.iter_sections() if s.name.startswith(".text.")]


def find(name):
    item, = [(u,s) for u,s in sections if s.name.endswith(name)]
    return item


def refs(unit, section):
    rel = unit.get_section_by_name(".rela"+section.name)
    symbols = unit.get_section(rel["sh_link"])
    out = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or unit.get_section(sym["st_shndx"]).name
        assert r["r_addend"] == -4
        out[r["r_offset"]] = (r["r_info_type"],name)
    return out


def match(item, base, edges):
    raw = item[1].data()
    offset, = target.address_offsets(base,len(raw))
    expected = data[offset:offset+len(raw)]
    result = bytearray(raw)
    print(item[1].name, hex(base), "raw", sum(a==b for a,b in zip(raw,expected)), len(raw), raw.hex())
    records = refs(*item)
    assert records.keys() == edges.keys()
    for pos,(kind,name) in records.items():
        expected_kind, hint, dest = edges[pos]
        assert kind == expected_kind and hint in name
        print(hex(pos), kind, name, hex(dest))
        result[pos:pos+4] = pack("<i",dest-base-pos-4)
    assert result == expected
    return records


insert, = [(u,s) for u,s in sections if "10insert_mut" in s.name]
assert insert[1].data_size == 320
a = match(insert,0x454e530,{
    43:(9,"4grow17",0x64eaea8),114:(4,"wrap_copy",0x45789c0),167:(4,"wrap_copy",0x45789c0),
    271:(2,".rodata.",0x7d3dad),278:(2,".data.rel.ro.",0x648f368),289:(9,"panic_fmt",0x64df6b8),
    302:(4,"Row",0x4532890),310:(4,"_Unwind_Resume",0x63f0a50),316:(9,"panic_in_cleanup",0x64df4c0)})
grow = find(a[43][1])
assert grow[1].data_size == 144
b = match(grow,0x455f840,{13:(9,"8grow_one",0x64e6730),104:(9,"memmove",0x64df568),140:(9,"memcpy",0x64df508)})
one = find(b[13][1])
assert one[1].data_size == 100
edges = {54:(4,"11finish_grow",0x43bd550),96:(9,"handle_error",0x64df498)}
c = match(one,0x43bc210,edges)
print("unmatched finish_grow length", find(c[54][1])[1].data_size, "vs 233")
wrong, = [(u,s) for u,s in sections if "8grow_one" in s.name and s.name != one[1].name]
assert wrong[1].data_size == 100
assert wrong[1].data()[46:50] == pack("<I",20)
for item, case in [(wrong,edges),(one,{**edges,54:(4,"11finish_grow",0x43bd551)}),
                   (one,{**edges,96:(9,"handle_error",0x64df499)})]:
    try:
        match(item,0x43bc210,case)
    except AssertionError:
        print("rejected",item[1].name,case)
    else:
        raise AssertionError("accepted incorrect growth")
print("equal builds and all three full relocated bodies matched", flush=True)
with TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp)/"rings"
    check_call(["rustc","--edition=2024","-O","--test",here/"growth.rs","-o",exe])
    result = check_output([exe,"--test-threads=1"],text=True)
    print(result.split("; finished in")[0].strip())
