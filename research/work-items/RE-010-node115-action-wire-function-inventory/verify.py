"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every M row is a seed class row of RE-010-node115-action-wire-owned-inventory. Every B row holds a first-party Location of action-wire, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: dropping the B or M row that a C row is called from, or shifting a C row, must fail checks 1 or 3.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, mapped_seeds  # noqa: E402


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


SEEDS = set()


def check(rows, F, callers):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'M', 'C')}
    for r in rows:
        va, end = int(r['start_va'], 16), int(r['end_va'], 16)
        if va not in F.by or F.by[va][1] != end:
            bad.append(('not an FDE extent', r['start_va']))
            continue
        n = collections.Counter(F.component[p[0]] for p in F.locations[va] if p[0] in F.component)
        if r['set'] == 'B':
            others = {k: v for k, v in n.items() if k != ME}
            fixed = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component and p not in F.travels}
            ok = n[ME] and {'own-location': fixed == {ME},
                            'own-location-majority': others and n[ME] > max(others.values()),
                            'own-location-upward': others and set(others) <= LOWER}.get(r['rule'])
            if not ok:
                bad.append(('B rule does not hold', r['start_va']))
        if r['set'] == 'M' and va not in SEEDS:
            bad.append(('M row outside the owner-inventory seeds', r['start_va']))
        if r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
    return bad


def with_c_row(rows, F, callers):
    """rows, or, once every private callee is registered and no C row is left, rows with one A row relabelled C: an A row
    without a Location whose callers are all other counted rows, so that the C controls still test the rule."""
    if any(r['set'] == 'C' for r in rows):
        return rows
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'M')}
    for r in rows:
        va = int(r['start_va'], 16)
        if r['set'] == 'A' and not F.locations[va] and callers[va] and callers[va] <= counted - {va}:
            relabelled = [dict(r, set='C', rule='private-callee;control') if x is r else x for x in rows]
            if not check(relabelled, F, callers):
                return relabelled
    raise SystemExit('no row can stand in for the C controls')


def main():
    F, callers = F_and_callers()
    SEEDS.update(va for va, _ in mapped_seeds(F))
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in ('A', 'B', 'M', 'C')]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    rows = with_c_row(rows, F, callers)
    controls['unchanged_rows_pass'] = not check(rows, F, callers)
    c_callers = set().union(*(callers[int(r['start_va'], 16)] for r in rows if r['set'] == 'C'))
    seed = next((r for sets in (('B', 'M'), ('A',)) for r in rows
                 if r['set'] in sets and int(r['start_va'], 16) in c_callers), None)
    controls['seed_set'] = seed['set'] if seed else None
    dropped = [r for r in rows if r is not seed]
    controls['drop_one_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    c = next(r for r in rows if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
