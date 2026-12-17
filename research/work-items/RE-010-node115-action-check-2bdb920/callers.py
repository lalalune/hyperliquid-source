"""List direct E8 rel32 calls to 0x2bdb920 in node 115 .text and the FDEs that hold them."""
import csv
from pathlib import Path
import re
import struct
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
TARGET = 0x2bdb920
LEDGER = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
with open(ROOT / "artifacts/node/115/hl-node", "rb") as fh:
    elf = ELFFile(fh)
    text = elf.get_section_by_name(".text")
    fh.seek(text["sh_offset"])
    blob = fh.read(text["sh_size"])
    base = text["sh_addr"]
sites = []
for m in re.finditer(b"\xe8", blob):
    p = m.start()
    if p + 5 <= len(blob) and base + p + 5 + struct.unpack_from("<i", blob, p + 1)[0] == TARGET:
        sites.append(base + p)
print("direct E8 call sites to", hex(TARGET), [hex(s) for s in sites])
rows = list(csv.DictReader(open(LEDGER, newline=""), delimiter="\t"))
for s in sites + [TARGET]:
    hit = [r for r in rows if int(r["start_va"], 16) <= s < int(r["end_va"], 16)]
    for r in hit:
        print(hex(s), "in uncompared ledger extent", r["start_va"], r["end_va"], r["size"],
              r["same_neighbour_attribution_inference"] or "(no bracket)")
