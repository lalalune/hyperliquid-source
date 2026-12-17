"""Check failure status instructions in the pinned #115 handler without running it."""
from pathlib import Path
import sys
import hashlib
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(data).hexdigest() != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise SystemExit("unexpected input")
elf = sections(data)
text = next(s for s in elf if s["name"] == ".text")
delta = text["offset"] - text["address"]
bounds = [(r["start"], r["end"]) for r in eh_frame_records(data, elf)[1]
          if r["start"] <= 0x2e3fdeb < 0x2e4082b < r["end"]]
if len(bounds) != 1:
    raise SystemExit("handler frame changed")
start, end = bounds[0]
cs = Cs(CS_ARCH_X86, CS_MODE_64)
lines = [f"frame {start:#x}..{end:#x}"]
for site, reg, size in [(0x2e3fdeb, "bp", 4), (0x2e4082b, "eax", 5)]:
    blob = data[delta + site:delta + site + size]
    def status(raw):
        return list(cs.disasm_lite(raw, site)) == [(site, size, "mov", reg + ", 0x1f4")]
    if not status(blob):
        raise SystemExit(f"invalid status move at {site:#x}")
    for value in [499, 501]:
        changed = blob[:2 if size == 4 else 1] + value.to_bytes(size - (2 if size == 4 else 1), 'little')
        if status(changed):
            raise SystemExit("accepted modified status")
    lines.append(f"{site:#x} {blob.hex()} mov {reg}, 0x1f4")
print("\n".join(lines))
