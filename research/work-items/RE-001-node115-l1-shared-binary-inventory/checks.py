"""Checks behind `l1_shared_inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import l1_shared_inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def again(facts, b):
    """The facts of a changed binary record, without a new search for keys."""
    g = copy.copy(facts)
    g.b, g.derive, g.maps = b, {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}, dict(facts.maps)
    return g


def main():
    b = I.features.Binary()
    facts = I.Facts(b)
    rows = I.read('inventory.tsv')
    old = {int(r['start'], 16): r for r in rows}
    owners = {a: r['owner_on_main'] for a, r in old.items() if r['owner_on_main']}
    want = {a: tuple(r[c] for c in I.COLUMNS[2:7]) for a, r in old.items()}
    packets, hands = I.packet_evidence(), I.hand()

    def decide(x=b, f=facts):
        return I.decide(x, f, owners, hands, packets)
    out, bad = decide()
    need(not bad, 'every condition of decisions.tsv holds in #115: %d functions, %d conditions' % (len(hands), sum(len(r['checks'].split()) for r in hands.values())))
    # A registered function outside the table has no row, so an unregistered user or neighbour that is new here shows up as a difference.
    extra = {a for a in out if a not in want and out[a][3] in ('user', 'neighbour')}
    need({a: v for a, v in out.items() if a not in extra} == want, 'inventory.tsv is reproduced: %d candidates' % len(want))
    windows = {int(r['start'], 16) for r in I.read('registered-near.tsv')}
    need(extra == windows, '%d functions that use or stand beside an owned one have a window of another owner and are not in the table (registered-near.tsv)' % len(extra))
    sys.path.insert(0, str(I.ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    need(all(b.size[a] == int(r['bytes']) for a, r in old.items()), 'every candidate is one whole .eh_frame function')
    need(all(r['strength'] in ('strong', 'probable') for r in rows if I.counted(r)), 'every owned function has strong or probable evidence')
    need(all(v == (I.HERE / n).read_text() for n, v in I.tables(rows).items()), 'moves.tsv, on-hold.tsv, undecided.tsv and open.tsv follow from inventory.tsv')
    s = json.loads((I.HERE / 'summary.json').read_text())
    now = I.summarize(rows)
    need({k: s[k] for k in now} == now, 'summary.json counts the tables: %(functions)d functions, %(bytes)d bytes' % s['owned'])
    listed = {r['start']: r['side'] for r in I.read('differences.tsv')}
    here, there = I.differences(rows)
    need(listed == {**dict.fromkeys(here, 'owned here'), **dict.fromkeys(there, 'owned in effects.tsv')}, 'differences.tsv lists all %d functions on which effects.tsv and this table differ' % len(listed))
    rules = I.patterns()
    files = {x[0] for a in b.starts for x in b.first_party(a) if x[0].startswith('l1/src/')}
    need({f for f in files if I.component(f, rules) == 'l1-shared'} == set(I.spec.FILES), 'the eight files are the l1-shared files among the %d l1/src files in Locations' % len(files))
    writers = [a for a in facts.keys['ValueState'] if all(facts.pair(a, 1))]
    tests = [a for a in out if out[a][0] == 'owned' and any(c.startswith('maps-of:') for c in hands.get(a, {'checks': ''})['checks'].split())]
    others = [a for a in b.starts if a not in out and b.size[a] < 1000 and any(a in b.callees[t] for t in tests)]
    need(len(writers) > 15 and not any(all(facts.pair(a, 0)) for a in others),
         'the %d quorum tests walk two maps like the %d writers of ValueState; none of the %d other functions they call does' % (len(tests), len(writers), len(others)))

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () if a == 0x1EEB790 else t for a, t in b.types.items()}
    need(decide(broken, again(facts, broken))[0].get(0x1EEB790) != want[0x1EEB790], 'control: without its derive text the decision on 0x1eeb790 changes')
    g = again(facts, b)
    g.keys = {**facts.keys, 'UniqueKeyState': facts.keys['UniqueKeyState'] - {0x28A05E0}}
    need(decide(b, g)[0].get(0x28A05E0) != want[0x28A05E0], 'control: without the keys qst and vts the decision on 0x28a05e0 changes')
    broken = copy.copy(b)
    broken.locations = {a: () if a == 0x2BB7270 else v for a, v in b.locations.items()}
    need(decide(broken, again(facts, broken))[0].get(0x2BB7270) != want[0x2BB7270], 'control: without its Location 0x2bb7270 is not owned')
    broken = copy.copy(b)
    broken.callees = collections.defaultdict(set, {a: v - {0x2BB98A0} for a, v in b.callees.items()})
    need(any('0x2bb68e0' in x for x in decide(broken, again(facts, broken))[1]), 'control: without its call to 0x2bb98a0 the decision on 0x2bb68e0 fails')
    need(not facts.test(0x3686D90, 'maps-of:0x367b220') and not facts.test(0x36872C0, 'maps-of:0x36799d0'), 'control: 0x3686d90 and 0x36872c0 do not fit the maps of each other\'s writer')
    need(not facts.test(0x3686D90, 'maps-of:0x3be7e80'), 'control: a function that is no writer of ValueState is refused as the model')
    need(not facts.test(0x3BE7E80, 'at:0:e0,e8,110,119') and not facts.test(0x4228310, 'result-of:0x3be7fc0') and not facts.test(0x3D97A90, 'only-through:0x3be8660'),
         'control: a wrong offset, a wrong source of the receiver and a wrong caller are refused')
    need(not facts.test(0x28961E0, 'letters:a,n,v'), 'control: a writer of MainAgent is no writer of ExtraAgent')
    short = I.bodykeys.covered(('c:authorize', 's:Users'), 'authorizedUsers')
    need(not short and I.bodykeys.covered(('c:authorized', 'c:dUsers'), 'authorizedUsers'), 'control: parts that leave a gap do not make a key')
    need(I.summarize([dict(r, decision='undecided') if r['start'] == '0x2bb7270' else r for r in rows]) != now, 'control: leaving one owned function out changes the summary')


def measured():
    import measure as M
    b, starts = M.Binary(), M.owned()
    for a in starts:
        mine = {to for _, to, _ in M.decode(b, a)}
        scan = {x[2] for x in b.row[a].calls} | {x[2] for x in b.row[a].refs}
        if scan != mine:
            need(False, 'the two decodes of %#x find different addresses' % a)
    need(True, 'the two decodes of the %d owned functions agree on every branch and rip-relative operand' % len(starts))
    found = M.references(b, starts)
    data, calls, unwind, operands = (M.rows_of(n) for n in ('data.tsv', 'calls.tsv', 'unwind.tsv', 'operands.tsv'))
    need([r[:5] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.PARTS)))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    want = json.loads((I.HERE / 'measure.json').read_text())
    n = want.pop('windows_with_placed_relocation_fields')
    need(M.placed(set(starts)) >= n, 'at least %d owned windows are raw-equal only since a packet placed their relocation fields' % n)
    need(M.numbers(unwind, data, calls, M.extras(found, data)) | {'operands': M.operand_numbers(operands)} == want, 'measure.json follows from the four tables and the binary')
    rows = I.read('inventory.tsv')
    need(M.operand_table(b, rows) == operands, 'operands.tsv follows from the operand audit: %d functions with an open data operand' % len(operands))
    live = {w[2]: w for w in M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size, b.image)}
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'no verdict']
    need(set(fresh) == {r[0] for r in unwind} and all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind), 'every owned function has an unwind row, and no verdict of this checkout is worse than the recorded one')

    # Corruption controls
    fewer = M.references(b, starts[1:])
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    base = {k: v for k, v in want.items() if k != 'operands'}
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(unwind, cut, calls, M.extras(found, cut)) != base, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[0][2] = 'cfa-and-table'
    need(M.numbers(worse, data, calls, M.extras(found, data)) != base, 'control: one changed unwind verdict changes the totals')
    need(M.operand_numbers(operands[1:]) != want['operands'], 'control: one dropped operand row changes the totals')
