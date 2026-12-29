"""RE-005 #3917. Resolve the request allocation calls from ThinLTO objects."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack
from subprocess import check_output
import sys

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917", digest, sys.version.split()[0], elftools.__version__)
for tool in ["rustc", "cargo", "readelf"]:
    print(check_output([tool, "--version"], text=True).splitlines()[0])
target = ELFFile(BytesIO(data))
frames = check_output(["readelf", "-wf", node])
dynamic = check_output(["readelf", "-Wr", node], text=True).splitlines()


def body(start, end):
    entry = f"pc={start:016x}..{end:016x}"
    assert frames.count(entry.encode()) == 1
    offset, = target.address_offsets(start, end-start)
    result = data[offset:offset+end-start]
    print(entry, sha256(result).hexdigest())
    return result


def slot(address, dest):
    row, = [r for r in dynamic if r.startswith(f"{address:016x} ")]
    assert "R_X86_64_RELATIVE" in row and row.endswith(f" {dest:x}")
    print(row)


native = here.parents[1] / "RE-002-node115-jemalloc-source-link"
report = json.loads((native / "linked-comparison.json").read_text(encoding="utf-8"))
linked = (native / "linked-code.bin").read_bytes()
assert report["target_sha256"] == digest
assert sha256(linked).hexdigest() == report["code_sha256"]


def allocator(symbol, address):
    record, = [r for r in report["records"] if r["builds"][0]["symbol"] == symbol]
    start = record["start"]
    actual = body(start, record["end"])
    offset = record["offset"]
    assert linked[offset:offset+len(actual)] == actual
    assert sha256(actual).hexdigest() == record["sha256"]
    slot(address, start)
    print(symbol, record["id"])
    return 9, symbol, address


def objects(directory):
    paths = sorted((Path(directory) / "release/deps").glob("request.growth.growth.*.o"))
    assert paths
    return {p.name: p.read_bytes() for p in paths}


first = objects(sys.argv[1])
assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
assert first == objects(sys.argv[2])
units = [ELFFile(BytesIO(b)) for b in first.values()]
sections = [(u, s) for u in units for s in u.iter_sections() if s.name.startswith(".text.")]


def find(name):
    item, = [(u, s) for u, s in sections if s.name.endswith(name)]
    return item


def match(item, base, end, edges):
    unit, section = item
    raw = section.data()
    expected = body(base, end)
    assert len(raw) == len(expected)
    print("target", expected.hex())
    print(section.name, "raw", sum(a == b for a, b in zip(raw, expected)), len(raw), raw.hex())
    result = bytearray(raw)
    rel = unit.get_section_by_name(".rela" + section.name)
    symbols = unit.get_section(rel["sh_link"])
    refs = {}
    for r in rel.iter_relocations():
        pos = r["r_offset"]
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or unit.get_section(sym["st_shndx"]).name
        kind, hint, dest = edges[pos]
        assert kind == r["r_info_type"] and hint in name and r["r_addend"] == -4
        if hint.startswith("_rjem_"):
            assert name == hint
        assert pos not in refs
        refs[pos] = name
        print(hex(pos), kind, name, hex(dest))
        result[pos:pos+4] = pack("<i", dest-base-pos-4)
    assert refs.keys() == edges.keys() and result == expected
    for pos, (_, _, dest) in edges.items():
        bad = result.copy()
        bad[pos:pos+4] = pack("<i", dest+1-base-pos-4)
        assert bad != expected
    print("matched", len(result), "rejected shifted destinations", len(edges))
    return refs


slot(0x64eaea8, 0x455f840)
slot(0x64e6730, 0x43bc210)
slot(0x64df498, 0x141e264)
insert, = [(u, s) for u, s in sections if "10insert_mut" in s.name]
a = match(insert, 0x454e530, 0x454e670, {
    43: (9, "4grow17", 0x64eaea8), 114: (4, "wrap_copy", 0x45789c0),
    167: (4, "wrap_copy", 0x45789c0), 271: (2, ".rodata.", 0x7d3dad),
    278: (2, ".data.rel.ro.", 0x648f368), 289: (9, "panic_fmt", 0x64df6b8),
    302: (4, "Row", 0x4532890), 310: (4, "_Unwind_Resume", 0x63f0a50),
    316: (9, "panic_in_cleanup", 0x64df4c0)})
b = match(find(a[43]), 0x455f840, 0x455f8d0, {
    13: (9, "8grow_one", 0x64e6730), 104: (9, "memmove", 0x64df568),
    140: (9, "memcpy", 0x64df508)})
c = match(find(b[13]), 0x43bc210, 0x43bc274, {
    54: (4, "11finish_grow", 0x43bd550), 96: (9, "handle_error", 0x64df498)})
match(find(c[54]), 0x43bd550, 0x43bd639, {
    111: allocator("_rjem_rallocx", 0x64df580),
    125: allocator("_rjem_realloc", 0x64df588),
    168: allocator("_rjem_mallocx", 0x64df590),
    179: allocator("_rjem_malloc", 0x64df480)})
