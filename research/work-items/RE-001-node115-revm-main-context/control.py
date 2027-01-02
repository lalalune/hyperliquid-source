"""Test the default feature set without shortening a comparison window."""
import io
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

from replay import prior, sha, fde_extents, MAIN

image = prior.NODE.read_bytes()
if not (sha(image) == prior.SHA):
    raise AssertionError()
extent, = [f for f in fde_extents(image)[1] if f["start"] == MAIN]
found = []
for path in (Path(sys.argv[1]) / "obj").glob("main_context.revm_handler-*.rcgu.o"):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    for s in obj.get_section_by_name(".symtab").iter_symbols():
        if "MainContext$GT$7mainnet" in s.name and s["st_size"]:
            raw = obj.get_section(s["st_shndx"]).data()
            if not (len(raw) == s["st_size"] and not s["st_value"]):
                raise AssertionError()
            found.append(raw)
raw, = found
if not (len(raw) == 1246 and extent["end"]-MAIN == 1263):
    raise AssertionError()
print("Linux AMD64 node #115", prior.SHA)
print(hex(MAIN), "target", extent["end"]-MAIN, "default features", len(raw), sha(raw))
print("rejected unequal extents")
