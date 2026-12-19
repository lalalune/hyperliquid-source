"""Why issue item 0x549fe10 is not counted: its Locations and the place of each caller (issue 3913)."""
import sys, csv
sys.path.insert(0, "research/work-items/RE-004-node115-fees-function-inventory")
from inventory import F_and_callers, registry
F, callers = F_and_callers()
reg = registry()
inv = {int(r["start_va"], 16): r for r in csv.DictReader(open("research/work-items/RE-004-node115-fees-function-inventory/inventory.tsv"), delimiter="\t")}
for va in (0x549fe10,):
    print(hex(va), "locations:", sorted({p[0] for p in F.locations[va]}))
    for c in sorted(callers[va]):
        w = reg.get(c)
        print("  caller", hex(c), inv[c]["set"] if c in inv else "-", (w["component"] + ":" + str(w.get("dependency"))) if w else "unregistered")
