"""Checks behind node_runtime_inventory.py --check and node_runtime_measure.py --check. Every control changes one input and must change the answer."""
import collections, copy, json, sys  # noqa: E401

import node_runtime_inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


def main():
    f = I.facts.Facts()
    sys.path.append(str(I.ITEMS / 'RE-004-node115-fees-independent-review/scripts'))
    from elfown import Elf
    other = Elf(str(I.facts.TARGET))
    need(sorted(x[:2] for x in other.fdes() if other.where(x[0]) == '.text') == [(a, f.end[a]) for a in f.starts],
         '%d function extents equal the independent .eh_frame reader of the fees review' % len(f.starts))

    saved = I.read('inventory.tsv')
    owners = {int(r['start'], 16): r['owner_on_main'] for r in saved if r['owner_on_main']}
    # A user of a listed function can stand outside the table; its owner column was read from the registry and is not decided again.
    d = I.Decider(f, owners)
    keep = [[r[k] for k in I.KEEP[:7]] for r in saved]
    now = [['%#x' % a, '%#x' % f.end[a], str(f.size[a]), *(' '.join(s.split()) for s in d.decide(a))] for a in (int(r['start'], 16) for r in saved)]
    need(now == keep, '%d decisions are reproduced from the binary, the published rules and the recorded owners' % len(now))
    listed = {int(r['start'], 16) for r in saved}
    # Without the registry every function outside the table counts as unregistered, so only the parts that rest on the binary are asked for again.
    own = {a for a in f.locations if d.node_lines(a)[0]}
    need(own <= listed, 'all %d functions with a line of node/src outside consensus/ are in the table' % len(own))
    typed = {a for a, ts in f.types.items() if any(d.type_owner.get(t.split('::')[0], ('',))[0] == I.ME for t in ts)}
    need(typed <= listed, 'all %d functions whose derive text names a type of node-runtime are in the table' % len(typed))
    need(all(a in listed for a in d.old if a in f.end), 'every function of the first function list (RE-012-node115-node-runtime-function-inventory) is in the table')
    for name, content in I.tables(saved).items():
        need((I.HERE / name).read_text() == content, name + ' follows from inventory.tsv')
    need(all(r['strength'] != 'weak' for r in I.read('moves.tsv')), 'no weak row asks for another owner')
    need(all('decides it' in r['evidence'] for r in saved if r['decision'] == 'undecided'), 'every undecided function names what would decide it')

    # Corruption controls
    changed = [dict(r) for r in saved]
    next(r for r in changed if I.counted(r))['decision'] = 'library'
    need(I.summarize(changed) != I.summarize(saved), 'control: one changed decision changes the summary')
    bare = copy.copy(f)
    bare.locations = {}
    lost = [r for r in saved if r['evidence'].startswith('own lines') and r['decision'] == I.ME and I.Decider(bare, owners).decide(int(r['start'], 16))[1] == 'R5a'][:1]
    need(not lost, 'control: without Locations no function is decided by an own line')
    bare = copy.copy(f)
    bare.types = {}
    e = I.Decider(bare, owners)
    gone = [r for r in saved if r['evidence'].startswith('derive text names') and e.decide(int(r['start'], 16))[0] != r['decision']]
    need(len(gone) > 50, 'control: without derive texts %d decisions change' % len(gone))
    e = I.Decider(f, owners)
    e.travel = e.travel | {x[:2] for x in f.locations[0x564D390]}
    need(d.decide(0x564D390)[0] == I.ME and e.decide(0x564D390)[1] == 'R7', 'control: a line that travels no longer decides 0x564d390')


def measured():
    import node_runtime_measure as M
    b, starts = I.facts.Facts(), M.owned()
    found = M.M.references(b, starts)
    data, calls, fields = ([list(r.values()) for r in I.read(n)] for n in ('data.tsv', 'calls.tsv', 'fields.tsv'))
    unwind = [list(r.values()) for r in I.read('unwind.tsv')]
    need([r[:5] for r in M.M.data_table(b, found[0], M.M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.M.PARTS)))
    need([r[:4] for r in M.M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    want = json.loads((I.HERE / 'measure.json').read_text())
    need(M.numbers(unwind, data, calls, fields, M.M.extras(found, data)) == want, 'measure.json follows from the four tables and the binary')
    need([int(r[0], 16) for r in unwind] == starts == [int(r[0], 16) for r in fields], 'every owned function has an unwind row and a field row')
    live = {w[2]: w for w in M.M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')

    # Corruption controls
    fewer = M.M.references(b, starts[1:])
    need([r[:4] for r in M.M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(unwind, cut, calls, fields, M.M.extras(found, cut)) != want, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[0][3] = 'cfa-and-table'
    need(M.numbers(worse, data, calls, fields, M.M.extras(found, data)) != want, 'control: one changed unwind verdict changes the totals')
    need(collections.Counter(r[3] for r in unwind) == want['unwind'], 'the unwind totals add up to the owned functions')
    row = next(r for r in fields if r[2] != '0' and not r[4])
    a = int(row[0], 16)
    at = min(M.operands(b, a))
    shifted = {'relocations': [{'offset': at + 1}]}
    need(M.field_table(b, [a], {a: shifted}, {a: ''})[0][4] == str(at + 1), 'control: a field moved by one byte lies on no operand')
