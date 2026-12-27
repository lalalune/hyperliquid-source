"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, json, sys

import inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def reg_owner(b, a):
    return I.registry(b, ()).get(a, ('',))[0]


def main():
    b = I.light.Light()
    sys.path.insert(0, str(I.ITEMS / 'RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.light.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [r[:2] for r in b.rows], '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    del other
    saved = I.read('inventory.tsv')
    owners = {int(r['start'], 16): (r['owner_on_main'], r['label_on_main']) for r in saved if r['owner_on_main']}
    d = I.Decider(b, owners)
    now = d.table()
    need(now == [[r[k] for k in I.KEY] for r in saved], '%d decisions are reproduced from the binary, the tables of this folder and the recorded owners' % len(now))
    need(json.loads((I.HERE / 'summary.json').read_text()) == I.summarize(saved), 'summary.json follows from inventory.tsv')
    for name, t in I.views(saved).items():
        need((I.HERE / name).read_text() == t, name + ' follows from inventory.tsv')

    # The state-root tree
    t, rows = d.tree, {int(r['start'], 16): r for r in saved}
    need(len(I.Tree(b).vtables) == 1088 and len(t.methods) > 1400, 'the two launchers lead to 1,088 vtables of the trait by data alone; with the direct calls of the tree there are %d vtables and %d methods' % (len(t.vtables), len(t.methods)))
    both = [f for f, k in t.methods.items() if len(k) != 1]
    need(not both, 'no function is a visitor in one vtable and a constructor in another')
    owned = set(t.methods) | set(t.helpers) | set(I.LAUNCHERS)
    out = {u for a in t.methods for u in b.users(a)} - owned
    need(not out, 'no function outside the tree calls a method or forms a vtable that holds it')
    blind = I.Decider(b, {})
    mine = {a for a, r in rows.items() if r['decision'] == I.ME}
    lost = {a for a in mine if blind.decide(a)[0] != I.ME}
    need(not lost, 'with an empty registry the same %d functions are abci' % len(mine))
    more = {a for a in blind.population() if blind.decide(a)[0] == I.ME} - mine
    need(all('/' in rows[a]['owner_on_main'] if a in rows else '/' in reg_owner(b, a) for a in more), 'without the registry only %d functions that main tags as library code would join' % len(more))
    need(all(r['strength'] in ('strong', 'probable') for r in saved if r['decision'] == I.ME), 'no weak row is decided as abci')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')

    # Corruption controls
    one = I.Tree(b, I.LAUNCHERS[:1])
    need(len(one.methods) < len(I.Tree(b).methods), 'control: from one launcher only %d methods are reached' % len(one.methods))
    need(not I.Tree(b, (0x269a1b0,)).methods.keys() & t.methods.keys(), 'control: a function that forms other vtables, not those of the trait, reaches no method')
    e = I.Decider(b, owners)
    del e.keys[0x2787d20]
    need(d.decide(0x2787d20)[1] == 'R1' and e.decide(0x2787d20)[1] == 'R7', 'control: without its name AbciDigest 0x2787d20 is weak')
    e = I.Decider(b, owners)
    e.lines = lambda a: []
    need(d.decide(0x2bb37c0)[1] == 'R5a' and e.decide(0x2bb37c0)[1] == 'R7', 'control: without its own line 0x2bb37c0 is weak')
    changed = [dict(r) for r in saved]
    changed[next(i for i, r in enumerate(changed) if I.counted(r))]['decision'] = 'library'
    need(I.summarize(changed) != I.summarize(saved), 'control: one changed decision changes the count')


def measured():
    import measure as M
    b, starts = I.light.Light(), M.owned()
    found = M.references(b, starts)
    data, calls, unwind = (M.rows_of(n) for n in ('data.tsv', 'calls.tsv', 'unwind.tsv'))
    graph = set().union(*(b.uses(a) for a in starts))
    need({int(r[0], 16) for r in calls} == graph, 'the %d called or referenced functions are those of the call graph, which another decoder made' % len(graph))
    need([r[:5] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.PARTS)))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    want = json.loads((I.HERE / 'measure.json').read_text())
    need(M.numbers(unwind, data, calls, M.extras(found, data)) == want, 'measure.json follows from the three tables and the binary')
    live = {w[2]: w for w in M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'no verdict']
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size)}
    need(set(fresh) == {r[0] for r in unwind} and all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind), 'no unwind verdict of this checkout is worse than the recorded one; each `equal` is proved again from the binary')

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
