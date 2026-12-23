"""Static call references to #115 functions. Usage: xrefs.py ADDR... (hex). Reads artifacts/node/115/hl-node only. MIT."""
import re, struct, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
T = [int(a, 16) for a in sys.argv[1:]]
f = open("artifacts/node/115/hl-node", "rb"); e = ELFFile(f)
rel = {}
for s in e.iter_sections():
    if isinstance(s, RelocationSection) and s.name == ".rela.dyn":
        for r in s.iter_relocations():
            if r["r_addend"] in T: rel.setdefault(r["r_addend"], []).append(r["r_offset"])
tx = e.get_section_by_name(".text"); d = tx.data(); base = tx["sh_addr"]
calls = {}
for m in re.finditer(rb"[\xe8\xe9]", d):
    i = m.start(); t = base + i + 5 + struct.unpack("<i", d[i + 1:i + 5])[0]
    if t in T: calls.setdefault(t, []).append(base + i)
for t in T:
    print(hex(t), "rel32 call/jmp sites:", [hex(x) for x in calls.get(t, [])], "RELATIVE slots:", [hex(x) for x in rel.get(t, [])])
