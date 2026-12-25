"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every E row has callers, no first-party Location of another component, and calls a counted A, B or M row (that
   every caller is a registered action-dispatch window is a registry fact, checked by checks.py). Every M row is a proved own-type or own-location bridge row of RE-001-node115-function-owners. Every B row holds a first-party Location of bridge, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: a shifted start must fail check 1; a row called C that has a Location or another caller, check 3.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, mapped_seeds, callees  # noqa: E402


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


SEEDS = {va for va, _ in mapped_seeds()}


def check(rows, F, callers):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'M', 'E', 'C')}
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
        if r['set'] == 'E':
            abm = {int(x['start_va'], 16) for x in rows if x['set'] in ('A', 'B', 'M')}
            if set(n) - {ME} or not callers[va] or not callees(F, va) & abm:
                bad.append(('E rule does not hold', r['start_va']))
        if r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
    return bad


def main():
    F, callers = F_and_callers()
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in ('A', 'B', 'M', 'E', 'C')]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    # No counted row needs the rules B, M, E or C any more, so the controls change registered rows.
    first = rows[0]
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is first else r for r in rows]
    controls['shift_start_rejected'] = bool(check(shifted, F, callers))
    located = next(r for r in counted if F.locations[int(r['start_va'], 16)])
    relabelled = [dict(r, set='C') if r is located else r for r in rows]
    controls['C_row_with_a_Location_rejected'] = any(k[0].startswith('C') for k in check(relabelled, F, callers))
    outside = next(r for r in counted if (n := callers[int(r['start_va'], 16)]) and not F.locations[int(r['start_va'], 16)]
                   and not n <= {int(x['start_va'], 16) for x in counted})
    relabelled = [dict(r, set='C') if r is outside else r for r in rows]
    controls['C_row_with_another_caller_rejected'] = any(k[0].startswith('C') for k in check(relabelled, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
