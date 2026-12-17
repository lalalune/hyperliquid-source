"""Print the .eh_frame FDE extents of the functions this packet names. Static read only."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
fdes = dict((f["start"], f["end"]) for f in eh_frame_records(image)[1])
for va in (0x154d390, 0x155c8d0, 0x155cd10, 0x1533700, 0x1533a00, 0x1503330, 0x1500d20, 0x1603620):
    print("0x%x..0x%x %d B" % (va, fdes[va], fdes[va] - va))
