"""Checks of inventory.tsv that use the registry or other packets, not its own rules (issue 3917).

1. Every caller of every E row is a registered action-dispatch window without a dependency tag.
2. Where each row of the earlier RE-011-node115-bridge-mapped-inventory is now.
3. Where each open function of issue 3917 is now.
4. A rows whose owners.tsv owner is not bridge.
"""
import collections, csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, registry, owners  # noqa: E402

inv = {int(r['start_va'], 16): r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')}
reg = registry()
own = owners()
F, callers = F_and_callers()


def place(va):
    if va in inv:
        return 'inventory ' + inv[va]['set'] + ' ' + inv[va]['rule'].split(';')[0]
    if va in reg:
        w = reg[va]
        return 'registered ' + w['component'] + (':' + w['dependency'] if w.get('dependency') else '')
    o = own.get(va, {})
    return 'not counted, owners.tsv ' + (o.get('owner') or '-') + ' ' + o.get('class', '') + ' ' + o.get('rule', '')


bad = 0
print('E rows and their callers')
for va, r in sorted(inv.items()):
    if r['set'] != 'E':
        continue
    cs = sorted(callers[va])
    ok = cs and all(c in reg and reg[c]['component'] == 'action-dispatch' and not reg[c].get('dependency') for c in cs)
    bad += not ok
    print(' ', hex(va), r['size'], 'callers', ' '.join(hex(c) for c in cs), 'all action-dispatch' if ok else 'FAIL')

print('earlier mapped inventory rows by place now (functions, bytes)')
where, size, ex = collections.Counter(), collections.Counter(), collections.defaultdict(list)
for r in csv.DictReader(open(PACKET.parent / 'RE-011-node115-bridge-mapped-inventory/inventory.tsv'), delimiter='\t'):
    va = int(r['start_va'], 16)
    k = place(va)
    where[k] += 1
    size[k] += int(r['size'])
    ex[k].append(hex(va))
for k, n in sorted(where.items(), key=lambda kv: (-kv[1], kv[0])):
    print(' ', n, size[k], k, ' '.join(ex[k][:4]))

ISSUE = ['0x5afedf0', '0x5aff7c0', '0x368a570', '0x368acd0', '0x368b9d0', '0x368c5b0', '0x368d380', '0x3c6f090',
         '0x44f9a70', '0x44f9bd0', '0x413b940', '0x5281fd0', '0x21fe290', '0x41682a0', '0x222f910', '0x4199450',
         '0x514ef40', '0x34f2b10', '0x30f5f90', '0x2f84690', '0x40b5b20', '0x1e75780']
print('issue 3917 items')
for a in ISSUE:
    print(' ', a, place(int(a, 16)))

disputed, dsize = collections.Counter(), collections.Counter()
for va, r in inv.items():
    if r['set'] == 'A' and r['owners_owner'] != 'component:bridge':
        k = (r['owners_class'], r['owners_owner'])
        disputed[k] += 1
        dsize[k] += int(r['size'])
print('A windows whose owners.tsv owner is not bridge', sum(disputed.values()), sum(dsize.values()))
for k, v in disputed.most_common():
    print(' ', v, dsize[k], k)
print('failures', bad)
sys.exit(1 if bad else 0)
