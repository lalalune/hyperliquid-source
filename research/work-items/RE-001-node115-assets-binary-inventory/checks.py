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
    owners |= {int(r['start'], 16): (r['owner_on_main'], '') for r in I.read('registered.tsv')}
    need(I.state.proved(b), 'every argument of state.tsv is shown by the binary')
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table_rows()
    if now != keep:
        have, want = {tuple(r) for r in now}, {tuple(r) for r in keep}
        print('differ: %s / %s' % (sorted(have - want)[:3], sorted(want - have)[:3]))
    need(now == keep, '%d decisions are reproduced from the binary, the rules, the hand-written tables and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    for name, make in (('open.tsv', I.still_open), ('weak.tsv', I.weak), ('moves.tsv', I.moves)):
        need(make(saved) == (I.HERE / name).read_text(), name + ' follows from inventory.tsv')
    need(I.differences(saved, d.ruled) == (I.HERE / 'differences.tsv').read_text(), 'differences.tsv is every function that effects.tsv and this table answer differently')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] or r['how'] == 'by-hand' or 'own line says' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    count = {a for a, r in rows.items() if I.counted(r)}
    need(all(rows[a]['strength'] in ('strong', 'probable') and rows[a]['rule'] in ('R1', 'R2b', 'R4', 'R5a', 'P') for a in count), 'every owned function has a strong or probable sign of its own')
    need(set(d.hand) | set(d.keyed) <= set(rows), 'every function of decisions.tsv and keys.tsv is in the table, and what these files say holds in the body')
    near = {a for a in b.starts if d.mine(a)}
    need(near <= set(rows), 'all %d functions with a Location in a file of assets are decided' % len(near))
    need(all(r['decision'] != 'undecided' or r['strength'] == 'weak' for r in saved) and not {r['start'] for r in I.read('weak.tsv')} & {r['start'] for r in I.read('moves.tsv')}, 'a weak row changes no owner')

    # Corruption controls
    def without(**change):
        broken = copy.copy(b)
        for k, v in change.items():
            setattr(broken, k, v)
        return I.Decider(broken, owners)
    e = without(types={a: () for a in b.types})
    lost = [a for a in count if rows[a]['how'] == 'derive-text' and not e.own(a)]
    need(len(lost) > 100, 'control: without derive texts %d functions of assets are no longer found' % len(lost))
    e = without(locations={a: () for a in b.locations})
    need(d.own(0x3c43150)[2] == 'own-line' and not e.own(0x3c43150), 'control: without Locations 0x3c43150 is not the function with perp_meta.rs:247')
    need(d.own(0x3d19800)[2] == 'receiver' and not e.own(0x3d19800), 'control: without Locations 0x3d19800 has no proved receiver')
    e = without(names={a: () for a in b.names})
    need(d.own(0x26888b0) and not e.own(0x26888b0), 'control: without field names 0x26888b0 is not a reader of PerpAssetInfo')
    need(not I.bodykeys.holds(b, 0x180b830, 'read', ['name', 'szDecimals', 'coin']), 'control: 0x180b830 does not compare its input with a key that TokenSpec lacks')
    d.up_cache[0x23ca650] = 'outside', set(), set()
    try:
        d.decide(0x23ca650)
        need(False, 'control: a hand decision without its type name is refused')
    except SystemExit as x:
        need('0x23ca650' in str(x), 'control: a hand decision is refused when its condition fails: ' + str(x))
    said = I.state.rows()
    k = next(i for i, r in enumerate(said) if r[2:4] == ('Exchange', 'from'))
    keep_rows, I.state.rows = I.state.rows, lambda: said[:k] + [(*said[k][:2], 'Clearinghouse', *said[k][3:])] + said[k + 1:]
    try:
        I.state.proved(b)
        need(False, 'control: a wrong type in state.tsv is refused')
    except SystemExit as x:
        need(hex(said[k][0]) in str(x), 'control: %d arguments of state.tsv are shown by the binary, and a wrong type for %#x is refused' % (len(said), said[k][0]))
    I.state.rows = keep_rows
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
    live = {w[2]: w for w in M.windows.data_windows(M.PARTS)}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size)}
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'no verdict']
    need(all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind), 'no unwind verdict of this checkout is worse than the recorded one; each `equal` is proved again from the binary')
    need(set(fresh) == {r[0] for r in unwind}, 'every owned function has an unwind row')

    who = I.read('targets.tsv')
    left = [r[0] for r in calls if r[5] in ('none', 'unmatched')]
    need([r['target'] for r in who] == left and all(int(r['bytes']) == b.size[int(r['target'], 16)] for r in who), 'targets.tsv says who owns each of the %d callees without a matching window' % len(left))
    decided = {r['start']: r for r in I.read('inventory.tsv')}
    for r in who:
        mine = decided.get(r['target'])
        library = r['owner'] == 'foundation/vendored-crates'
        if (r['owner'] == 'assets') != (mine is not None and I.counted(mine)) or library and mine is not None and mine['locations']:
            need(False, 'targets.tsv and inventory.tsv agree on %s' % r['target'])
    need(True, 'targets.tsv calls a callee ours only if inventory.tsv owns it, and library code only if it names no source line of ours')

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
