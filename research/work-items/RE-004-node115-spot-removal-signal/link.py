"""Verify the in-object signal -> removal -> first-store chain and both view calls."""
import importlib.util
import cleanup
from io import BytesIO
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

base = "research/work-items/RE-004-node115-spot"
sys.path.insert(0, base + "-signal-views")
import join
from join import check, sha

probe = Path(base + "-trigger-removal")
spec = importlib.util.spec_from_file_location("removal", probe / "census.py")
stores = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stores)

directory = Path(sys.argv[1])
# The old checker named its opaque function remove. The concrete one is both.
check(join.caller.CALLS[0] == ("6remove", 4, stores.BOTH), "old call")
join.caller.CALLS[0] = ("4both17h", 4, stores.BOTH)
report = join.join(directory)
doc, bodies = stores.analyze(directory)
check(bodies == (probe / "bodies.bin").read_bytes(), "removal drift")
first, both = doc["records"]
edge = report["signal"]["calls"][0]
check(edge["symbol"] == ".text." + both["symbol"] and edge["target"] == both["start"], "removal")
check(both["edges"][0]["symbol"] == first["symbol"], "first")
objects = [ELFFile(BytesIO(p.read_bytes())) for p in sorted(directory.glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
obj, = [o for o in objects if o.get_section_by_name(".text." + report["signal_symbol"])]
for row in [first, both, *report["views"]]:
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(row["symbol"])
    raw = obj.get_section(sym["st_shndx"]).data()
    check(sym["st_info"]["bind"] == "STB_LOCAL" and sym["st_size"] == len(raw), "local")
    check(sha(raw) == row.get("source_body_sha256", row.get("body_sha256")), "local hash")
    print(row["symbol"], len(raw), sha(raw))
print(hex(edge["site"]), edge["symbol"], "->", hex(edge["target"]), "->", hex(first["start"]))
print("Signal", report["signal_symbol"], "unchanged, no window")
ring, = [e for e in both["edges"] if e["binding"] == "0x24cddc0"]
print("Initial symbol-name lookup misses fields", ring["symbol"], ring["helper"]["non_relocation_difference_offsets"])
# The account erase instantiation is a compiler alias. Recover the actual
# relocation table by the section it applies to, independent of symbol name.
(owner, alias), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                if s.name == ring["symbol"] and s["st_size"]]
index = alias["st_shndx"]
section = owner.get_section(index)
primary = section.name.removeprefix(".text.")
symbol, = owner.get_section_by_name(".symtab").get_symbol_by_name(primary)
for candidate in (symbol, alias):
    check(candidate["st_info"]["type"] == "STT_FUNC" and candidate["st_shndx"] == index
          and candidate["st_size"] == section["sh_size"] == 243 and candidate["st_value"] == 0,
          "alias bounds")
table, = [s for s in owner.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
check(primary != alias.name and table.name == ".rela" + section.name, "alias table")
rel, = table.iter_relocations()
callee = owner.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name
check((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (185, 4, -4)
      and "wrap_copy" in callee and section.data()[184:189] == b"\xe8" + bytes(4), "call")
image = stores.ref.x.load_image(expected=stores.views.DIGEST)
erase = stores.helper(objects, primary, image, 0x24cddc0)
check(erase["relocation_qualified"] and erase["edges"] == [[185, callee, "0x24db830"]], "erase")
print("Same section", index, primary, table.name)
print("Account erase via sh_info", erase["raw_equal_bytes"], erase["bytes"], erase["edges"])
wrap = stores.helper(objects, callee, image, 0x24db830)
print("Wrap", wrap["raw_equal_bytes"], wrap["bytes"], wrap["relocation_qualified"])
check(wrap["relocation_qualified"], "wrap mismatch")
print("Wrap fields", wrap["fields"])
native = stores.ref.blob_at(image, 0x24cddc0, 243)
edges = [{"binding": "0x24db830"}]
stores.views.place(0x24cddc0, section.data(), native, erase["fields"], edges)
print("Erase controls", stores.views.controls(0x24cddc0, section.data(), native, erase["fields"], edges))

cleanup.verify(obj, report, stores, image, objects)
