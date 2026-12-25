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

from inventory import SEED_OTHER_OWNER
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def direct_calls(va):
    lo, hi = va, F.by[va][1]
    code = F.image.read('.text', lo, hi - lo)
    return [int(i.op_str, 16) for i in md.disasm(code, lo) if i.mnemonic == 'call' and i.op_str.startswith('0x')]


print('seeds counted under another component:', ', '.join('%s %s' % (hex(k), v) for k, v in sorted(SEED_OTHER_OWNER.items())))
for va, twin_caller in ((0x4816260, 0x1a212f0),):
    for c in sorted(callers[va]):
        w = reg.get(c)
        print(hex(va), 'caller', hex(c), (w['component'] + ' ' + w['label']) if w else 'unregistered')
        tw = reg.get(twin_caller)
        print('  twin of caller', hex(twin_caller), tw['component'], 'same extent length', F.by[c][1] - c == F.by[twin_caller][1] - twin_caller)
        a, b = direct_calls(c), direct_calls(twin_caller)
        slot = [i for i, x in enumerate(a) if x == va]
        for i in slot:
            t = reg.get(b[i])
            print('  call slot', i, 'of', len(a), '->', hex(b[i]), (t['component'] + ' ' + t['label']) if t else 'unregistered')
