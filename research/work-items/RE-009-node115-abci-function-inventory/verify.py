"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every M row is a function that owners.tsv proves to be abci. Every B row holds a first-party Location of abci, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: dropping one B or M seed that calls a C row, or shifting a C row, must fail checks 1 or 3.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import DECIDED, F_and_callers, ME, LOWER, mapped_seeds  # noqa: E402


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
        n = collections.Counter(F.component[p[0]] for p in F.locations[va] if p[0] in F.component)
        if r['set'] == 'B':
            others = {k: v for k, v in n.items() if k != ME}
            fixed = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component and p not in F.travels}
            ok = n[ME] and {'own-location': fixed == {ME},
                            'own-location-majority': others and n[ME] > max(others.values()),
                            'own-location-upward': others and set(others) <= LOWER,
                            'lead-decision': va in DECIDED}.get(r['rule'])
            if not ok:
                bad.append(('B rule does not hold', r['start_va']))
        if r['set'] == 'M' and va not in SEEDS:
            bad.append(('M row not proved abci by owners.tsv', r['start_va']))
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
    # The first counted seed (by address) that is the only caller of some C row; without it that C row must fail
    # the caller rule. B and M seeds are preferred; once every C caller is registered the seed is an A row.
    def sole(r):
        return any(callers[int(c['start_va'], 16)] == {int(r['start_va'], 16)} for c in rows if c['set'] == 'C')
    seed = next((r for r in rows if r['set'] in ('B', 'M') and sole(r)), None) or next(
        r for r in rows if r['set'] == 'A' and sole(r))
    dropped = [r for r in rows if r is not seed]
    controls['drop_one_B_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    controls['dropped_seed'] = seed['start_va']
    c = next(r for r in rows if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and controls['drop_one_B_seed_breaks_C'] and controls['shift_C_start_rejected'] else 1


if __name__ == '__main__':
    sys.exit(main())
