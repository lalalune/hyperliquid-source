"""Print the #115 call-site table (LSDA) of 0x2c99a40: call range, landing pad, action, as offsets in the function."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import os
os.chdir(ROOT)
import unwind_compare_115 as u
t = u.load_target()
f = t.frame(0x2c99a40)
print("0x2c99a40 call sites (start, length, landing pad, action), offsets in hex")
for a, n, lp, act in f["sites"]:
    print("  +%x..+%x -> %s action %d" % (a, a + n, "+%x" % lp if lp else "none", act))
pads = sorted({lp for a, n, lp, act in f["sites"] if lp and act})
print("landing pads reached with action 1 (calls made while unwinding):", " ".join("+%x" % p for p in pads))
