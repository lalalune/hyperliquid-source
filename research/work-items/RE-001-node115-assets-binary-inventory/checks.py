"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def main():
    b = I.features.Binary()
    sys.path.insert(0, str(I.ROOT / 'research/work-items/RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.features.scan.TARGET))
    need(sorted(f[:2] for f in other.fdes() if other.where(f[0]) == '.text') == [(r.start, r.end) for r in b.rows],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(b.rows))
    need(all(r.decoded for r in b.rows), 'every function decodes to its last byte')

    saved = I.read('inventory.tsv')
    owners = {int(r['start'], 16): (r['owner_on_main'], r['label_on_main']) for r in saved if r['owner_on_main']}
    owners |= {int(r['start'], 16): (r['owner_on_main'], r['label_on_main']) for r in I.read('registered.tsv')}
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table_rows()
    if now != keep:
        have, want = {tuple(r) for r in now}, {tuple(r) for r in keep}
        print('differ: %s / %s' % (sorted(have - want)[:3], sorted(want - have)[:3]))
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned and undecided functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    count = {a for a, r in rows.items() if I.counted(r)}
    need(set(d.hand) <= set(rows), 'every hand decision is in the table and what it needs holds')
    near = {a for a in b.starts if d.mine(a)[0]}
    need(near <= set(rows), 'all %d functions with a Location in a file of assets are decided' % len(near))
    left = [a for a, r in rows.items() if r['owner_on_main'].split('/')[0] == I.ME and a not in count]
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('dependency', 'drop-glue', 'field-key', 'derive-text', 'by-hand', 'enum-text', 'module-order', 'ruling') for a in left),
         'no window leaves assets for want of evidence when only assets reaches it')
    mixed = [t for t, v in d.twins.items() if len({rows[a]['decision'] for a in d.same[t] if a in rows}) > 1]
    need(not mixed, 'copies of the %d functions in the runs and with field names have one answer' % len(d.twins))

    # Corruption controls
    def without(**change):
        broken = copy.copy(b)
        for k, v in change.items():
            setattr(broken, k, v)
        return I.Decider(broken, owners)
    e = without(types={a: () for a in b.types})
    lost = [a for a in count if rows[a]['rule'] == 'derive-text' and not e.own(a)]
    need(len(lost) > 100, 'control: without derive texts %d functions of assets are no longer found' % len(lost))
    e = without(locations={a: () for a in b.locations})
    need(not (e.own(0x3c43150) or ('',))[0] == 'method-line' and d.own(0x3c43150)[0] == 'method-line', 'control: without Locations 0x3c43150 is not the function with perp_meta.rs:247')
    e = without(names={a: () for a in b.names})
    need(not e.own(0x26888b0) and d.own(0x26888b0), 'control: without field names 0x26888b0 is not a reader of PerpAssetInfo')
    paths = d.paths(0x23ca650)
    d.up_cache[0x23ca650] = paths[0], set(), paths[2]
    try:
        d.decide(0x23ca650)
        need(False, 'control: a hand decision without its type name is refused')
    except SystemExit as x:
        need('0x23ca650' in str(x), 'control: a hand decision is refused when its condition fails: ' + str(x))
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
