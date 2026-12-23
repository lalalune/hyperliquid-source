"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every B row holds a evm_rpc/src Location of evm-rpc, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Every B closure-body row is listed in closure-bodies.tsv and its caller chain holds:
   the body's only caller is the shim, the shim's only caller the helper, the helper's only caller the
   origin, and the origin is a counted row.
6. Negative controls: dropping one B seed or shifting a C row must fail checks 1 or 3; a wrong shim
   or origin must fail the closure chain.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, closures, chain_ok  # noqa: E402


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


def check(rows, F, callers):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'C')}
    seeds = {c[0]: c for c in closures()}
    for r in rows:
        va, end = int(r['start_va'], 16), int(r['end_va'], 16)
        if va not in F.by or F.by[va][1] != end:
            bad.append(('not an FDE extent', r['start_va']))
            continue
        n = collections.Counter(F.component[p[0]] for p in F.locations[va] if p[0] in F.component)
        if r['set'] == 'B' and r['rule'] == 'closure-body':
            c = seeds.get(va)
            if not c or not chain_ok(callers, *c) or c[3] not in counted:
                bad.append(('closure-body chain does not hold', r['start_va']))
            continue
        if r['set'] == 'B':
            others = {k: v for k, v in n.items() if k != ME}
            fixed = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component and p not in F.travels}
            ok = n[ME] and {'own-location': fixed == {ME},
                            'own-location-majority': others and n[ME] > max(others.values()),
                            'own-location-upward': others and set(others) <= LOWER}.get(r['rule'])
            if not ok:
                bad.append(('B rule does not hold', r['start_va']))
        if r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
    return bad


def main():
    F, callers = F_and_callers()
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in ('A', 'B', 'C')]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    seed = next(r for r in rows if r['set'] == 'B' and r['rule'] == 'own-location')
    dropped = [r for r in rows if r is not seed]
    controls['drop_one_B_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    c = next(r for r in rows if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    body, shim, helper, origin = closures()[0]
    controls['closure_wrong_shim_rejected'] = not chain_ok(callers, body, shim + 0x10, helper, origin)
    controls['closure_wrong_origin_rejected'] = not chain_ok(callers, body, shim, helper, origin + 0x10)
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
