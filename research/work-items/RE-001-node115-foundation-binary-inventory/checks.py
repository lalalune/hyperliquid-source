"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import inventory as I
import spec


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
    rows = {int(r['start'], 16): r for r in saved}
    owners = {a: (r['owner_on_main'], r['label_on_main']) for a, r in rows.items() if r['owner_on_main']}
    d = I.Decider(b, owners, known=set(rows))
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table()
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    print('      %d functions next to owned ones had a window when the table was written and are not in it' % len(d.skipped))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    need(all(r['evidence'] for r in saved) and set(d.hand) <= set(rows), 'every candidate has its evidence and every hand decision is in the table')
    inside = [a for a in b.starts if d.inside(a)]
    first = {x[0] for a in inside for x in b.first_party(a)}
    need(first and all(f.startswith(spec.FILES) for f in first) and set(inside) <= set(rows), 'the base part of .text has %d functions; its first-party Locations name %d files, all of base/src' % (len(inside), len(first)))
    files = {x[0] for a in b.starts for x in b.first_party(a) if x[0].startswith(spec.FILES)}
    need(len(files) == spec.FILE_COUNT and {d.owner_of_file(f) for f in files} == {spec.ME}, 'the %d base/src files in Locations belong to foundation by research/components.json' % len(files))
    where = {a for a in b.starts if d.base_only(a) or d.visitor(a) and not b.first_party(a) or d.derive[a] & set(spec.TYPES)}
    need(where <= set(rows), 'all %d functions whose only first-party Locations are base/src, that raise `duplicate key` or that name a type of the component are decided' % len(where))

    # Corruption controls
    def without(field, value=()):
        broken = copy.copy(b)
        setattr(broken, field, {a: value for a in b.starts})
        return I.Decider(broken, owners, known=set(rows), hand=[])
    plain = I.Decider(b, owners, known=set(rows), hand=[])
    need(plain.first(0x2773490)[0] == I.ME and (without('types').first(0x2773490) or ' ')[0] != I.ME, 'control: without derive texts 0x2773490 (BucketLimits) is not found')
    need(plain.first(0x596C600)[0] == I.ME and (without('texts').first(0x596C600) or ' ')[0] != I.ME, 'control: without texts the map visitor 0x596c600 is not found')
    need(plain.first(0x2B1D460)[0] == I.ME and without('locations').first(0x2B1D460)[0] == 'library', 'control: without Locations 0x2b1d460 (base/src/shell.rs) is library')
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[0x15EC360] = b.callers[0x15EC360] | {0x3EFB050}
    try:
        I.Decider(broken, owners).first(0x15EC360)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('0x15ec360' in str(x), 'control: one more caller makes a hand decision fail: ' + str(x))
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
