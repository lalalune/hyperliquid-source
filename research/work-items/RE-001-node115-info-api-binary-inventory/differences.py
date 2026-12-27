#!/usr/bin/env python3
"""differences.py --write | --check: where the list differs from the mapped inventory of RE-015 and from effects.tsv of the ownership rules. New code, MIT."""
import csv, sys
import inventory as I

MAPPED = I.ROOT / 'research/work-items/RE-015-node115-info-api-mapped-inventory/inventory.tsv'
EFFECTS = I.ROOT / 'research/work-items/RE-001-node115-ownership-rules/effects.tsv'


def rows(p):
    with p.open() as f:
        return {int(r.get('start') or r['address'], 16): r for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)}


def table():
    now, mapped, effects = {int(r['start'], 16): r for r in I.read('inventory.tsv')}, rows(MAPPED), rows(EFFECTS)
    out = []
    for a in sorted(set(now) | set(mapped)):
        n, m, e = now.get(a), mapped.get(a), effects.get(a)
        here = bool(n and I.counted(n))
        before = bool(m and m['ownership_class'] != 'registered_elsewhere')
        rule = e['owner_under_rules'] if e and e['strength'] != 'weak' else ''
        if here != before or rule and here != (rule == I.ME):
            out.append(['%#x' % a, n['bytes'] if n else m['size'], 'counted' if here else n['decision'] if n else 'not examined', m['ownership_class'] if m else 'not listed', rule or '-',
                        n['owner_on_main'] or 'none' if n else '-', n['evidence'][:200] if n else 'neither shows info-api nor is registered here nor is reached only from here'])
    return '\n'.join('\t'.join(r) for r in [['start', 'bytes', 'this_list', 'mapped_inventory', 'effects_strong_or_probable', 'owner_on_main', 'reason']] + out) + '\n'


t = table()
p = I.HERE / 'differences.tsv'
if '--write' in sys.argv:
    p.write_text(t)
elif p.read_text() != t:
    raise SystemExit('FAIL  differences.tsv does not follow from the tables')
print('ok    differences.tsv: %d rows' % (t.count('\n') - 1))
