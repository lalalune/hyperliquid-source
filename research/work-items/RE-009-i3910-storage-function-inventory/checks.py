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
for va in sorted(miss):
    r = old[va]
    print('  0x%x %s %s registry=%s re001=%s' % (va, r['size'], r['decision'], r['registry'], r['re001_owner']))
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
