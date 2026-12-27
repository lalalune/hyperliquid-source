"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, json, sys

import inventory as I


DROP = {'central': 0x2c820a0, 'timed': 0x5620aa0, 'recording': 0x5620aa0}  # drop glue that an outer router calls besides its wrappers


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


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

    # The switches and their arms, without the entry inventory
    outer = {'central': (0x2bda7c0, 0x2bdbaa0), 'timed': (0x54a3a00, 0x55f99b0), 'recording': (0x54a2f90, 0x55faa80)}
    rows = {int(r['start'], 16): r for r in saved}
    helpers = set.intersection(*(b.uses(o, 'c') for o, _ in outer.values()))
    for r in I.table('RE-010-node115-action-entry-inventory/entries.tsv'):
        o, i = outer[r['copy']]
        if int(r['wrapper_va'], 16) not in b.uses(o, 'c') or r['handler_va'] != '-' and int(r['handler_va'], 16) not in b.uses(i, 'c') | {i}:
            need(False, '%s %s is called by its router' % (r['copy'], r['variant']))
    need(True, 'the outer router of its copy calls each of the 276 wrappers, and the inner router calls each handler (it is itself the handler of multi_sig)')
    for c, (o, i) in outer.items():
        listed = d.wrappers[c]
        more = b.uses(o, 'c') - helpers - listed
        need(len(listed) == I.ARMS and more == {DROP[c]}, '%s: the outer router calls these 92 wrappers, %d functions that all three routers call, and the drop glue %#x' % (c, len(helpers), DROP[c]))
    left = {a for _, i in outer.values() for a in b.uses(i, 'c')} | {a for s in I.SELECTORS for a in b.uses(s, 'c')}
    need(left <= set(rows), 'every function that an inner router or a selector calls (%d) is decided' % len(left))
    routers = {u for o, _ in outer.values() for u in b.users(o)}
    need(len(routers) == 9 and all(rows[a]['rule'] in ('D3', 'R5a') for a in routers), 'the nine functions that hand an action to an outer router are decided by D3 (6) or by an own line of exchange (3)')
    scope = {a for a, r in rows.items() if r['decision'] == I.ME}
    blind = I.Decider(b, {})
    need(all(blind.decide(a)[0] == I.ME for a in scope), 'with an empty registry the same %d functions are action-dispatch by D1 to D4' % len(scope))
    near = {c for a in set(I.ROUTERS) | set(I.SELECTORS) | set(d.arms) for c in b.uses(a)}
    more = {a for a in near - scope if blind.decide(a)[0] == I.ME}
    need(all('/' in rows[a]['owner_on_main'] for a in more), 'without the registry only %d functions that main tags as library code would join' % len(more))
    need(all(r['strength'] in ('strong', 'probable') for r in saved if r['decision'] == I.ME), 'no weak row is decided as action-dispatch')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')

    # Corruption controls
    need(I.switch(b, 0x2c69220) is None and I.switch(b, 0x2bda7c0) is not None, 'control: a function that calls a router is not itself a switch over 92 variants')
    kept = dict(I.SELECTORS)
    I.SELECTORS[0x2c69220] = 'wrong'
    try:
        I.Decider(b, owners)
        need(False, 'control: a wrong switch is refused')
    except SystemExit as x:
        need('0x2c69220' in str(x), 'control: a wrong switch is refused: ' + str(x))
    I.SELECTORS.clear()
    I.SELECTORS.update(kept)
    e = I.Decider(b, owners)
    e.wrappers = {c: set(sorted(v)[:60]) for c, v in e.wrappers.items()}
    need(d.decide(0x2c206b0)[1] == 'D4' and e.decide(0x2c206b0)[1] == 'R7', 'control: with 60 of the 92 wrappers 0x2c206b0 is no admission check')
    e = I.Decider(b, owners)
    del e.arms[0x2830710]
    need(e.decide(0x2830710)[0] != I.ME, 'control: without its arm the handler of set_global is not found')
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
