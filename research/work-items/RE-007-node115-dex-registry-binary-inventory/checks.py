"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import inventory as I

LINE, KEYED, HAND = 0x2cf9fd0, 0x2bc03c0, 0x2bc44a0  # examples for the controls: a Location, a key set, a hand decision


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


class Bare(I.Decider):
    """Decider for a control that empties the names, so the key sets of keys.tsv are not looked for."""
    def __init__(self, b, owners):
        old, I.key_rows = I.key_rows, dict
        try:
            super().__init__(b, owners)
        finally:
            I.key_rows = old


def travelling(b, d):
    """The two source lines of the component that travel by inlining decide nothing (R5a)."""
    held = [a for a in b.starts if any(x[0].startswith('l1/src/dex_registry/') for x in b.all_locations.get(a, ()))]
    stay = [a for a in held if any(x[0].startswith('l1/src/dex_registry/') for x in b.locations[a])]
    alone = {a for a in stay if all(f.startswith('l1/src/dex_registry/') for f in d.files(a))}
    need(len(held) > len(stay) and all(d.own(a) for a in alone) and not any(d.core(a) for a in set(stay) - alone),
         '%d functions hold a line of l1/src/dex_registry/; %d hold one that does not travel, %d of them no line of another component: those are counted, the others not' % (len(held), len(stay), len(alone)))


def main():
    b = I.binary()
    sys.path.insert(0, str(I.ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')

    saved = I.read('inventory.tsv')
    owners = {int(r['start'], 16): (r['owner_on_main'], r['label_on_main']) for r in saved if r['owner_on_main']}
    library = {int(r['start'], 16): r['owner_on_main'] for r in I.read('library.tsv')}
    owners |= {a: (o, '') for a, o in library.items()}
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table()
    need(set(d.library) == set(library) and all('/' in o and not o.startswith(I.ME) for o in library.values()), '%d functions tagged as library code of another component are left out, listed in library.tsv' % len(library))
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    users = {int(x, 16) for x in summary.pop('users_of_owned_functions_without_a_window')}
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    need(I.weak(saved) == (I.HERE / 'weak.tsv').read_text(), 'weak.tsv is the counted functions whose owner nothing in the body shows')
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as dex-registry')
    if (I.HERE / 'moved.tsv').is_file():
        by, moved = {r['start']: r for r in saved}, I.read('moved.tsv')
        need(all((r['new_owner'] == I.ME) == I.counted(by[r['start']]) and r['strength'] in ('strong', 'probable') for r in moved),
             'the decisions of this table still ask for each of the %d owner moves in moved.tsv' % len(moved))
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    count = {a for a, r in rows.items() if I.counted(r)}
    need(set(d.hand) <= set(rows), 'every hand decision is in the table')
    need({a for a in b.starts if a not in owners and a not in count and (b.callees[a] | b.takes[a]) & count} >= users and users <= set(rows),
         '%d functions without a window that use an owned one are decided' % len(users))
    left = [a for a, r in rows.items() if r['owner_on_main'].split('/')[0] == I.ME and a not in count]
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('R1', 'R2', 'R3') for a in left), 'a function that leaves dex-registry and is reached from dex-registry alone is library or base code, or shows a type of its own')
    need(not I.differences(saved), 'no decided answer of effects.tsv, answers.tsv and answers-round-3.tsv of the ownership rules is contradicted')
    travelling(b, d)

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 100, 'control: without derive texts %d readers and writers of dex-registry types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(LINE) and d.core(LINE), 'control: without Locations %#x (l1/src/dex_registry/dex_registry.rs) is not found' % LINE)
    broken = copy.copy(b)
    broken.image = copy.copy(b.image)
    need(d.core(KEYED) and not I.bodykeys.holds(b, KEYED, 'parts', ['last_settlement_time', 'high_qc_round']), 'control: a key that the body of %#x does not have is not found' % KEYED)
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[HAND] = b.callers[HAND] | {0x3efb050, 0x2bdf8f0}
    try:
        I.Decider(broken, owners).decide(HAND)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('%#x' % HAND in str(x), 'control: a caller from another component makes a hand decision fail: ' + str(x))
    ruled = next(a for a, r in rows.items() if r['evidence'].startswith('answers-round-3.tsv'))
    d.ruled[ruled] = dict(d.ruled[ruled], body='0' * 12)
    try:
        d.decide(ruled)
        need(False, 'control: an answer for another body is refused')
    except SystemExit as x:
        need('another body' in str(x), 'control: an answer of the ownership rules for another body is refused: ' + str(x))
    changed = [dict(r) for r in saved]
    changed[next(i for i, r in enumerate(changed) if I.counted(r))]['decision'] = 'library'
    need(I.summarize(changed) != summary, 'control: one changed decision changes the count')
    need(now[1:] != keep, 'control: a dropped row is noticed')


def measured():
    import measure as M
    b, starts = I.features.Binary(), M.owned()
    prefixed = 0
    for a in starts:
        mine = collections.defaultdict(set)
        for _, to, prefix in M.decode(b, a):
            mine[to].add(prefix)
            prefixed += prefix
        scan = {x[2] for x in b.row[a].calls} | {x[2] for x in b.row[a].refs}
        if scan != set(mine):
            need(False, 'the two decodes of %#x find the same addresses: %s' % (a, ' '.join('%#x' % x for x in sorted(scan ^ set(mine))[:5])))
    need(prefixed > 0, 'the two decodes of the %d owned functions find the same addresses, %d operands of instructions with a 0x66 prefix included' % (len(starts), prefixed))
    found = M.references(b, starts)
    data, calls, unwind = (M.rows_of(n) for n in ('data.tsv', 'calls.tsv', 'unwind.tsv'))
    need([r[:5] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.PARTS)))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    want = json.loads((I.HERE / 'measure.json').read_text())
    need(M.numbers(unwind, data, calls, M.extras(found, data)) == want, 'measure.json follows from the three tables and the binary')
    live = {w[2]: w for w in M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size)}
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'no verdict']
    need(all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind), 'no unwind verdict of this checkout is worse than the recorded one; each `equal` is proved again from the binary')
    need(set(fresh) == {r[0] for r in unwind}, 'every owned function has an unwind row')

    # Corruption controls
    fewer = M.references(b, starts[1:])
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(unwind, cut, calls, M.extras(found, cut)) != want, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[0][2] = 'cfa-and-table'
    need(M.numbers(worse, data, calls, M.extras(found, data)) != want, 'control: one changed unwind verdict changes the totals')
    need(collections.Counter(r[2] for r in unwind) == want['unwind'], 'the unwind totals add up to the owned functions')
