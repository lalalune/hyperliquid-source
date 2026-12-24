"""Cross-check of inventory.tsv against the owner-checked storage inventory
(RE-009-i3910-storage-inventory-owners) and the owners table. Reports only; changes nothing."""
import collections, csv
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = {int(r['start_va'], 16): r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')}
old = {int(r['start'], 16): r for r in csv.DictReader(
    open(PACKET.parent / 'RE-009-i3910-storage-inventory-owners/inventory.tsv'), delimiter='\t')}
counted = {va for va, r in inv.items() if r['set'] in ('A', 'B', 'C')}
cross = collections.Counter((r['decision'], inv[va]['set'] if va in inv else 'not listed') for va, r in old.items())
print('owner-checked decision x this inventory')
for k, v in sorted(cross.items()):
    print(' ', v, k)
miss = [va for va, r in old.items() if r['decision'] in ('proved', 'lead') and va not in counted]
print('proved/lead rows not counted here', len(miss), sum(int(old[va]['size']) for va in miss))
import sys
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, registry  # noqa: E402
F, callers = F_and_callers()
reg = registry()
def where(va):
    w = reg.get(va)
    return '%s/%s' % (w['component'], w.get('dependency') or 'first-party') if w else 'unregistered'
for va in sorted(miss):
    r = old[va]
    cs = sorted(callers[va])
    print('  0x%x %s %s registry=%s callers=%s' % (va, r['size'], r['decision'], where(va),
          ' '.join('0x%x:%s' % (c, where(c)) for c in cs[:4]) or 'none'))
extra = [va for va in counted if va not in old or old[va]['decision'] not in ('proved', 'lead')]
print('counted rows outside proved/lead', len(extra), sum(int(inv[va]['size']) for va in extra))
for va in sorted(extra):
    print('  0x%x %s %s %s' % (va, inv[va]['size'], inv[va]['set'], old.get(va, {}).get('decision', 'not listed')))
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r['set'] == 'A' and r['owners_class'] == 'proved' and r['owners_owner'] != 'component:storage':
        k = (r['owners_owner'], r['owners_rule'])
        disputed[k] += 1; size[k] += int(r['size'])
print('A windows whose owners.tsv proved owner is not storage', sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(' ', v, size[k], k)

print('GOT-edge control: rerun the rules with every call or jump through a .got slot added as a caller edge')
import inventory as I  # noqa: E402
base = {r[0]: r[2:4] for r in I.build()}
plain = I.F_and_callers


def with_got():
    F2, C2 = plain()
    slots, n = I.got_addends(), 0
    for f in F2.functions:
        for _, kind, to in f[5]:
            if to in slots and slots[to] in F2.by:
                F2.callers[slots[to]].add(f[0])
                C2[slots[to]].add(f[0])
                n += 1
    print('  got edges added', n)
    return F2, C2


I.F_and_callers = with_got
moved = {va: r[2:4] for r in I.build() for va in [r[0]] if base.get(va) != r[2:4]}
I.F_and_callers = plain
for va, r in sorted(moved.items()):
    print('  0x%x %s -> %s registry=%s callers=%s' % (va, base.get(va), r, where(va),
          ' '.join('0x%x:%s' % (c, where(c)) for c in sorted(callers[va])[:4]) or 'none (got only)'))
print('rows changed by got edges', len(moved))
