"""Static facts behind the README observations for 0x4e4bc20 (run from the repository root; reads the captured ELF only)."""
import struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents
import numpy as np
d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
tx = [s for s in sections(d) if s["name"] == ".text"][0]; t = d[tx["offset"]:tx["offset"] + tx["size"]]
fde = sorted((f["start"], f["end"]) for f in fde_extents(d)[1] if f["section"] == ".text")
starts = [a for a, _ in fde]
seg = np.frombuffer(t, dtype=np.uint8); idx = np.nonzero(seg[:-5] == 0xe8)[0]
r32 = (seg[idx + 1].astype(np.int64) | (seg[idx + 2].astype(np.int64) << 8) | (seg[idx + 3].astype(np.int64) << 16) | (seg[idx + 4].astype(np.int64) << 24))
r32 = np.where(r32 >= 2**31, r32 - 2**32, r32); dest = tx["address"] + idx + 5 + r32
def callers(va):
    out = []
    for i in idx[dest == va]:
        site = tx["address"] + int(i); k = np.searchsorted(starts, site, side="right") - 1
        out.append((hex(site), hex(fde[k][0]), fde[k][1] - fde[k][0]))
    return out
for va in (0x4e4bc20, 0x545eaf0, 0x545fa30):
    print("direct E8 callers of", hex(va), "(site, containing FDE, length):", callers(va))
print("FDE of 0x4e4bc20:", [(hex(a), b - a) for a, b in fde if a == 0x4e4bc20])
o = tx["offset"] + 0x4e4bc20 - tx["address"]
imm = [struct.unpack_from("<Q", d, o + k)[0] for k in (0x0c, 0x1b, 0x2a, 0x39)]
print("SipHash initial state immediates:", [hex(x) for x in imm], [x.to_bytes(8, "big").decode() for x in imm])
