"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every M row is a seed class row of RE-004-node115-fees-owner-inventory. Every B row holds a first-party Location of fees, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: dropping the B or M row that a C row is called from, or shifting a C row, must fail checks 1 or 3.
   Without C rows: shifting the start of a seed row (a B or M row, else the first A row) and relabelling a non-seed A row as M must fail.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, mapped_seeds  # noqa: E402


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


SEEDS = {va for va, _ in mapped_seeds()}


def check(rows, F, callers):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'M', 'C')}
    for r in rows:
        va, end = int(r['start_va'], 16), int(r['end_va'], 16)
        if va not in F.by or F.by[va][1] != end:
            bad.append(('not an FDE extent', r['start_va']))
            continue
        if r['set'] not in ('A', 'B', 'M', 'C'):
            bad.append(('unknown set', r['start_va']))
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


def main():
    F, callers = F_and_callers()
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in ('A', 'B', 'M', 'C')]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    c_rows = [r for r in rows if r['set'] == 'C']
    if c_rows:
        c_callers = set().union(*(callers[int(r['start_va'], 16)] for r in c_rows))
        seed = next(r for r in rows if r['set'] in ('B', 'M') and int(r['start_va'], 16) in c_callers)
        dropped = [r for r in rows if r is not seed]
        controls['drop_one_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
        c = c_rows[0]
        shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
        controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    else:
        b = next((r for r in rows if r['set'] in ('B', 'M')), None) or next(r for r in rows if r['set'] == 'A')
        shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is b else r for r in rows]
        controls['shift_seed_start_rejected'] = bool(check(shifted, F, callers))
        a = next(r for r in rows if r['set'] == 'A' and int(r['start_va'], 16) not in SEEDS)
        as_m = [dict(r, set='M') if r is a else r for r in rows]
        controls['non_seed_as_M_rejected'] = bool(check(as_m, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
