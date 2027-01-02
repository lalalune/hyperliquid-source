"""Follow the request growth error relocation through both Rust failure paths."""
from io import BytesIO
from pathlib import Path
from runpy import run_path
from struct import pack, unpack
import sys

from elftools.elf.elffile import ELFFile

base = Path(__file__).resolve().parent.parent / "flat-request-allocator"
chain = run_path(str(base / "replay.py"))
match, find, slot = (chain[key] for key in ("match", "find", "slot"))


def read(va, size):
    offset, = chain["target"].address_offsets(va, size)
    return chain["data"][offset:offset+size]


for lib in ("alloc", "std"):
    pair = []
    for directory in sys.argv[1:]:
        path, = sorted((Path(directory) / "release/deps").glob(f"request.{lib}-*.o"))
        pair.append(path.read_bytes())
    assert len(pair) == 2 and pair[0] == pair[1]
    unit = ELFFile(BytesIO(pair[0]))
    chain["sections"].extend((unit, s) for s in unit.iter_sections()
                             if s.name.startswith(".text."))

dispatch = match(find(chain["c"][96]), 0x141e264, 0x141e279, {
    11: (9, "capacity_overflow", 0x64df6b0), 17: (9, "handle_alloc_error", 0x64df490)})
slot(0x64df490, 0x141e251)
failure = match(find(dispatch[17]), 0x141e251, 0x141e264, {
    15: (9, "rust_alloc_error_handler", 0x64df6a8)})
slot(0x64df6a8, 0x5c827a0)
match(find(failure[15]), 0x5c827a0, 0x5c827b3, {15: (9, "rust_oom", 0x64ec700)})
slot(0x64ec700, 0x5c9af00)
slot(0x64df6b0, 0x141e280)
overflow = find(dispatch[11])
refs = match(overflow, 0x141e280, 0x141e29d, {
    7: (2, ".rodata.", 0x456d73), 14: (2, ".data.rel.ro.", 0x63f3cf0),
    25: (9, "panic_fmt", 0x64df6b8)})
slot(0x64df6b8, 0x1680e80)
unit = overflow[0]
msg = unit.get_section_by_name(refs[7]).data()
location = unit.get_section_by_name(refs[14]).data()
rel = unit.get_section_by_name(".rela" + refs[14])
r, = rel.iter_relocations()
assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)
symbol = unit.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
terminated = unit.get_section(symbol["st_shndx"]).data()
assert symbol["st_value"] == 0
assert terminated.endswith(b"\0")
path = terminated[:-1]
assert len(path) == 80 and terminated == read(0x44a7ae, 81)
print("source terminator", terminated[-1:].hex(), "target following byte", read(0x44a7ae + len(path), 1).hex())
print("message", msg, "location", location.hex(), "path", path)
assert msg == read(0x456d73, len(msg)) == b"capacity overflow"
assert location == read(0x63f3cf0, 24)
assert unpack("<QQII", location) == (0, len(path), 28, 5)
slot(0x63f3cf0, 0x44a7ae)
assert path == read(0x44a7ae, len(path)) and path.endswith(b"/alloc/src/raw_vec/mod.rs")
for va, raw in [(0x456d73, msg), (0x63f3cf0, location), (0x44a7ae, path)]:
    assert read(va+1, len(raw)) != raw
    print("rejected shifted data", hex(va))
assert location[:16] + pack("<II", 5, 28) != read(0x63f3cf0, 24)
print("rejected swapped line/column")
