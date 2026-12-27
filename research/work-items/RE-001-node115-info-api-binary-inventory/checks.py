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
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table({int(r['start'], 16) for r in saved})
    need(d.population(near=False) <= {int(r['start'], 16) for r in saved}, 'every function that shows info-api, is registered there or is reached only from there is in the table')
    need(now == keep, '%d decisions are reproduced from the binary, the ownership rules and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    for name, f in (('open.tsv', I.still_open), ('moves.tsv', I.moves), ('weak.tsv', I.weak)):
        need(f(saved) == (I.HERE / name).read_text(), name + ' follows from inventory.tsv')
    need(all(r['strength'] != 'weak' for r in saved if r['decision'] == I.ME), 'no weak row is decided as info-api')
    need(all('decides it' in r['evidence'] for r in saved if r['decision'] == 'undecided'), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    lines = {a for a in b.starts if any(f.startswith(I.FILES) for f in {x[0] for x in b.first_party(a)})}
    need(lines <= set(rows), 'all %d functions with a line of info_server/src are in the table' % len(lines))
    texts = {a for a in b.starts if I.TYPE in d.type_of[a]}
    need(all(rows[a]['decision'] == I.ME for a in texts), 'all %d functions with a derive text of %s are decided as info-api' % (len(texts), I.TYPE))
    glue = [a for a, r in rows.items() if r['evidence'].startswith('drop glue')]
    need(glue and all(not b.types[a] and not b.first_party(a) for a in glue), '%d drop glue rows hold no line and no derive text' % len(glue))

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a in texts if not e.own(a)]
    need(len(lost) > 60, 'control: without derive texts %d functions of %s are no longer found' % (len(lost), I.TYPE))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    e = I.Decider(broken, owners)
    need(sum(bool(d.own(a)) and not e.own(a) for a in lines) > 100, 'control: without Locations the functions of info_server/src are not found')
    a = next(a for a in glue if len(b.callees[a]) > 1)
    broken = copy.copy(b)
    broken.types = dict(b.types) | {next(iter(b.callees[a])): ('Any',)}
    need(I.Glue(b).is_glue(a) and not I.Glue(broken).is_glue(a), 'control: a derive text one call deeper ends the answer drop glue for %#x' % a)
    need(not I.Glue(b).is_glue(I.REPLY), 'control: the reply writer, which also drops the reply, is not drop glue')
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
    only = next(int(r[2], 16) for r in calls if int(r[1]) == 1)  # the one caller of some function
    fewer = M.references(b, [a for a in starts if a != only])
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(unwind, cut, calls, M.extras(found, cut)) != want, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[0][2] = 'cfa-and-table'
    need(M.numbers(worse, data, calls, M.extras(found, data)) != want, 'control: one changed unwind verdict changes the totals')
    need(collections.Counter(r[2] for r in unwind) == want['unwind'], 'the unwind totals add up to the owned functions')
