"""Print the #115 facts the packet README cites: LSDA call sites, panic template, Location file, Qc drop head.

Usage from the repository root: python3 -B research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes/target_facts.py
Static reads of artifacts/node/115/hl-node only; nothing is executed.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x4_drain_reachability_static as x4  # noqa: E402
import capstone  # noqa: E402

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
_, fdes, _ = x4.fde_extents(data)
fde = next(f for f in fdes if f["start"] == 0x595fd20)
print("fde", hex(fde["start"]), hex(fde["end"]), "lsda", hex(fde["lsda"]))
for e in x4.parse_lsda(data, fde["lsda"], 0x595fd20)["entries"]:
    print("callsite", e["start"], e["end"], "pad", e["landing_pad"], "action", e["action"])
print("template 0x437ed9", x4.read(0x437ed9, data, 58)[1])
print("location file 0x43b044", x4.read(0x43b044, data, 27)[1])
loc = x4.read(0x64b68b0, data, 24)[1]
print("location 0x64b68b0 len/line/col", int.from_bytes(loc[8:16], "little"), int.from_bytes(loc[16:20], "little"), int.from_bytes(loc[20:24], "little"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for i in md.disasm(x4.read(0x5953240, data, 37)[1], 0x5953240):
    print("drop_qc %x: %s %s" % (i.address, i.mnemonic, i.op_str))
