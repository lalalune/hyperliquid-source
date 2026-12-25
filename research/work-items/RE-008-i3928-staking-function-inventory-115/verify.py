"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every M row is a closure or code-region row of the staking mapped inventory. Every B row holds a first-party Location of staking, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken, vtable or GOT-slot caller is a counted row. Every T row
   loads all field and struct tokens (at least 8) of the A row it names, and every caller (GOT slots included) is a counted row.
   Every P row has no first-party Location of another component, at least one direct, address-taken, vtable or
   GOT-slot caller that is a counted row, and at least API_MIN direct callees that are counted rows.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: dropping one B seed, shifting a C row, naming a wrong twin for a T row or dropping the
   counted callees of a P row must fail.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import API_MIN, COUNTED, F_and_callers, got_callers, ME, LOWER, TWIN_MIN, field_tokens, mapped_seeds  # noqa: E402


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


SEEDS = {va for va, _ in mapped_seeds()}
TOK = field_tokens()
GOT = None
CALLEES = None


def graph(F):
    """GOT-slot callers and direct callees, computed once."""
    global GOT, CALLEES
    if GOT is None:
        GOT = got_callers(sorted(F.by))
        CALLEES = collections.defaultdict(set)
        for to, cs in F.callers.items():
            for c in cs:
                CALLEES[c].add(to)


def api_ok(va, F, callers, counted):
    graph(F)
    foreign = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component} - {ME}
    return not foreign and (callers[va] | GOT[va]) & counted and len(CALLEES[va] & counted) >= API_MIN


def check(rows, F, callers):
    bad = []
    graph(F)
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in COUNTED}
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
            bad.append(('M row outside the mapped inventory', r['start_va']))
        if r['set'] == 'T':
            twin = int(r['note'], 16)
            if (not any(int(x['start_va'], 16) == twin and x['set'] == 'A' for x in rows) or len(TOK(twin)) < TWIN_MIN
                    or not TOK(twin) <= TOK(va) or not callers[va] or not callers[va] | GOT[va] <= counted):
                bad.append(('T twin rule does not hold', r['start_va']))
        if r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] | GOT[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
        if r['set'] == 'P' and not api_ok(va, F, callers, counted):
            bad.append(('P api rule does not hold', r['start_va']))
    return bad


def with_c_row(rows, F, callers):
    """rows, or, once every private callee is registered and no C row is left, rows with one A row relabelled C: an A row
    without a Location that a B seed (any counted row when no B row is left) calls and whose callers are all counted, so that the C controls still test the rule."""
    if any(r['set'] == 'C' for r in rows):
        return rows
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in COUNTED}
    seeds = {int(r['start_va'], 16) for r in rows if r['set'] == 'B' and r['rule'] == 'own-location'} or counted
    for r in rows:
        va = int(r['start_va'], 16)
        if r['set'] == 'A' and not F.locations[va] and callers[va] & seeds and callers[va] | GOT[va] <= counted - {va}:
            return [dict(r, set='C', rule='private-callee;control') if x is r else x for x in rows]
    raise SystemExit('no row can stand in for the C controls')


def main():
    F, callers = F_and_callers()
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in COUNTED]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    rows = with_c_row(rows, F, callers)
    controls['unchanged_rows_pass'] = not check(rows, F, callers)
    c_callers = set().union(*(callers[int(r['start_va'], 16)] for r in rows if r['set'] == 'C'))
    seed = next((r for r in rows if r['set'] == 'B' and r['rule'] == 'own-location'), None) \
        or next(r for r in rows if r['set'] != 'C' and int(r['start_va'], 16) in c_callers)
    dropped = [r for r in rows if r is not seed]
    controls['drop_one_B_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    c = next(r for r in rows if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    t = next((r for r in rows if r['set'] == 'T'), None)
    if t is None:  # every derive twin is now registered (set A); the control has nothing to perturb
        controls['wrong_T_twin_rejected'] = 'not applicable: no T rows'
    else:
        other = next(r['start_va'] for r in rows if r['set'] == 'A' and len(TOK(int(r['start_va'], 16))) >= TWIN_MIN
                     and not TOK(int(r['start_va'], 16)) <= TOK(int(t['start_va'], 16)))
        retwinned = [dict(r, note=other) if r is t else r for r in rows]
        controls['wrong_T_twin_rejected'] = any(k[0].startswith('T') for k in check(retwinned, F, callers))
    p = next((r for r in rows if r['set'] == 'P'), None)
    if p is None:  # every api row is registered: one A row that satisfies the same rule stands in for it
        live = {int(r['start_va'], 16) for r in rows if r['set'] in COUNTED}
        p = next(r for r in rows if r['set'] == 'A' and api_ok(int(r['start_va'], 16), F, callers, live))
        rows = [dict(r, set='P', rule='api;control') if r is p else r for r in rows]
    controls['P_row_passes'] = not check(rows, F, callers)
    gone = CALLEES[int(p['start_va'], 16)]
    unfed = [r for r in rows if int(r['start_va'], 16) not in gone]
    controls['drop_P_callees_breaks_P'] = any(k[0].startswith('P') for k in check(unfed, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
