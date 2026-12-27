"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, json, sys

import inventory as I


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
    need(now == [[r[k] for k in I.KEY] for r in saved], '%d decisions are reproduced from the binary, the ownership rules and the recorded owners' % len(now))
    need(json.loads((I.HERE / 'summary.json').read_text()) == I.summarize(saved), 'summary.json follows from inventory.tsv')
    for name, t in I.views(saved).items():
        need((I.HERE / name).read_text() == t, name + ' follows from inventory.tsv')
    rows = {int(r['start'], 16): r for r in saved}
    scope = {a for a, r in rows.items() if r['decision'] == I.ME}
    blind = I.Decider(b, {})
    need(all(blind.decide(a)[0] == I.ME for a in scope), 'with an empty registry the same %d functions are evm-rpc by R5a, R1, N, M and C' % len(scope))
    more = {a for a in blind.population() if blind.decide(a)[0] == I.ME} - scope
    need(all('/' in rows[a]['owner_on_main'] for a in more), 'without the registry only functions join that main tags as library code (%d)' % len(more))
    lines = {a for a in b.starts if any(x[0].startswith('evm_rpc/') for x in b.locations(a))}
    need(lines <= set(rows), 'every function with a panic Location in evm_rpc/ (%d) is decided' % len(lines))
    need(all(r['strength'] in ('strong', 'probable') for r in saved if r['decision'] == I.ME), 'no weak row is decided as evm-rpc')

    # Corruption controls
    need(d.closure(0x2a098b0)[0] == 0x2b215d0, 'the only way to 0x2a098b0 is the eth_call job 0x2b215d0')
    need(not d.closure(0x2a04660), 'control: 0x2a04660, which both simulations call, is no closure of one of them')
    need(d.registered(0x2cff780) == [0x2a05f60] and not d.registered(0x2a07040), 'control: a closure of one method ends in the registration function, the estimate body does not')
    kept, I.REGISTRARS = I.REGISTRARS, (0x2a06530,)
    need(not d.registered(0x2cff780), 'control: with a wrong registration function 0x2cff780 is not found')
    I.REGISTRARS = kept
    kept, I.TYPES = I.TYPES, set()
    need(d.decide(0x1e52610)[1] == 'R7', 'control: without the type ParamsObject the reader 0x1e52610 is not decided')
    I.TYPES = kept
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
