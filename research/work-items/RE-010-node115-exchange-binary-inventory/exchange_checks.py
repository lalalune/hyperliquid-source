"""Checks behind `exchange_inventory.py --check` and `bar.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import exchange_inventory as X

RAN = collections.Counter()


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    RAN['control' if what.startswith('control') else 'check'] += 1
    if not ok:
        raise SystemExit(1)


def inventory():
    b = X.features.Binary()
    facts = X.Facts(b)
    rows = X.rows_of()
    old = {int(r['start'], 16): r for r in rows}
    owners = {a: r['owner_on_main'] for a, r in old.items() if r['owner_on_main']}
    near = {int(r['start'], 16): r['owner_on_main'] for r in X.table(X.HERE / 'registered-near.tsv')}
    owners |= near
    want = {a: tuple(r[c] for c in X.COLUMNS[2:8]) for a, r in old.items()}
    ruled, earlier, leads = X.rulings(), X.earlier_list(), X.published_leads(b.end)

    def decide(f=facts, x=b, r=ruled, o=owners):
        return X.decide(x, f, o, r, earlier, leads)
    out = decide()
    need(out == want, 'inventory.tsv is reproduced: %d functions, with the owners of %d more that stand beside listed ones (registered-near.tsv)' % (len(want), len(near)))
    sys.path.insert(0, str(X.ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(X.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         'the %d function extents equal an independent .eh_frame reader' % len(b.rows))
    need(all(b.size[a] == int(r['bytes']) for a, r in old.items()), 'every row is one whole .eh_frame function')
    need(all(r['strength'] in ('strong', 'probable') for r in rows if r['decision'] == 'owned') and all(r['strength'] == 'weak' for r in rows if r['decision'] == 'held'),
         'owned rows have strong or probable evidence, held rows are weak')
    need(all(t == (X.HERE / n).read_text() for n, t in X.tables(rows).items()), 'open.tsv, moves.tsv and undecided.tsv follow from inventory.tsv')
    s = json.loads((X.HERE / 'summary.json').read_text())
    now = X.summarize(rows)
    need({k: s[k] for k in now} == now, 'summary.json counts the tables: %(functions)d functions, %(bytes)d bytes' % s['listed'])

    # Corruption controls, one per kind of evidence
    first = lambda how, d='owned': next(int(r['start'], 16) for r in rows if r['found_by'] == how and r['decision'] == d)  # noqa: E731

    def changed(a, **k):
        return decide(**k).get(a) != want[a]
    a = first('derive-text')
    g = copy.copy(facts)
    g.types = {x: v for x, v in facts.types.items() if x != a}
    need(changed(a, f=g), 'control: without its derive text the decision on %#x changes' % a)
    a = next(int(r['start'], 16) for r in rows if r['found_by'] == 'location' and r['decision'] == 'owned')
    x = copy.copy(b)
    x.locations = {**b.locations, a: ()}
    g = copy.copy(facts)
    g.b = x
    need(changed(a, f=g, x=x), 'control: without its Location the decision on %#x changes' % a)
    a = first('keys')
    g = copy.copy(facts)
    g.sets, g.by_name = {}, collections.defaultdict(set)
    need(changed(a, f=g), 'control: without the field sets the decision on %#x changes' % a)
    a = first('shared-rules')
    need(changed(a, r={k: v for k, v in ruled.items() if k != a}), 'control: without the answer of the shared rules the decision on %#x changes' % a)
    a = first('review')
    need(X.decide(b, facts, owners, ruled, earlier, leads, {}).get(a) != want[a], 'control: without review.tsv the decision on %#x changes' % a)
    a = first('registered', 'held')
    need(changed(a, o={k: v for k, v in owners.items() if k != a}), 'control: a held function rests on the registry alone: without its window %#x changes' % a)
    need(X.summarize([dict(r, decision='undecided') if r is rows[-1] or r['start'] == '%#x' % first('location') else r for r in rows]) != now,
         'control: leaving one listed function out changes the summary')
    need(RAN['control'] == 7, 'seven controls ran')


def bar():
    import bar as B
    M = B.M
    b, rows = M.Binary(), X.rows_of()
    starts = B.starts_of(rows)
    differ = [a for a in starts if {to for _, to, _ in M.decode(b, a)} != {x[2] for x in b.row[a].calls} | {x[2] for x in b.row[a].refs}]
    need(not differ, 'two decodes of the %d listed functions agree on every branch and rip-relative operand' % len(starts))
    found = M.references(b, starts)
    fields, unwind, data, calls = B.tables()
    need([r[:5] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d data addresses are reproduced' % len(data))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    live = {w[2]: w for w in M.windows()}
    lost = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not lost, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size, b.image)}
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'no verdict']
    need(set(fresh) == {r[0] for r in unwind} and all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind),
         'every listed function has an unwind row, and no verdict of this checkout is worse than the recorded one')
    want = json.loads((X.HERE / 'bar.json').read_text())
    want.pop('windows_whose_fields_a_packet_filled')
    named = X.table(X.HERE / 'callees.tsv')
    need(want.pop('fields_that_reach_code') == {k: sum(int(r[k]) for r in named) for k in B.CALLEES[2:]} | {'functions_with_an_unnamed_one': sum(r['no_symbol_recorded'] != '0' for r in named)},
         'callees.tsv adds up to the totals')
    count = lambda u=unwind, d=data, c=calls, f=fields: json.loads(json.dumps(B.numbers(rows, f, u, d, c, found), sort_keys=True))  # noqa: E731
    need(count() == want, 'bar.json follows from the tables and the binary')

    fewer = M.references(b, starts[1:])
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    i = next(i for i, r in enumerate(data) if r[5])
    need(count(d=data[:i] + [data[i][:5] + ['', '', '']] + data[i + 1:]) != want, 'control: one missing data window changes the totals')
    need(count(u=[unwind[0][:2] + ['cfa-and-table', '']] + unwind[1:]) != want, 'control: one changed unwind verdict changes the totals')
    need(count(f=fields[1:]) != want, 'control: one dropped open field changes the totals')
    need(RAN['control'] == 4, 'four controls ran')
