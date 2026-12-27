"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import inventory as I


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
    if not ok:
        raise SystemExit(1)


class Bare(I.Decider):
    """Decider for a control that empties the names, so the key sets of keys.tsv are not looked for."""
    def __init__(self, b, owners):
        old, I.key_rows = I.key_rows, dict
        try:
            super().__init__(b, owners)
        finally:
            I.key_rows = old


HANDLERS = range(0x646e4f8, 0x646e779, 8)  # slots with the read precompile handlers
PROVIDER = {0x38be800, 0x38be4a0, 0x3879900}  # constructor, address list and spec change of the read precompile provider


def handlers(b, d):
    """Do the read precompile handlers stand in one table, and does only the provider of the read precompiles load it?"""
    rows = {a for a, v in d.hand.items() if v[4].startswith('read precompile handler')}
    return len(rows) == 21 and rows == {b.image.relative.get(s) for s in HANDLERS[::4]} and all(set(b.slots[a]) & set(HANDLERS) and d.users(a) == PROVIDER for a in rows)


LTHASH = dict.fromkeys((0x2f87e00, 0x2f8fb40, 0x326a460, 0x3332c00, 0x40833f0, 0x411f770), 'l1/src/evm/evm_db.rs') | {0x36c5b50: 'l1/src/evm/hash.rs'}


def lines_above(d, a):
    """First-party source files that end the paths up the call graph; '' stands for a function without users and without a line."""
    seen, queue, out = {a}, [a], set()
    while queue:
        for c in (up := d.users(x := queue.pop())) - seen:
            seen.add(c)
            if f := d.files(c):
                out |= f
            else:
                queue.append(c)
        if not up and x != a:
            out.add('')
    return out


def left_out(b, d, rows, count):
    """Functions that only evm reaches and that hold the whole field or variant set, or pass the name, of an evm type, but are not counted (R1; a library tag on main does not matter)."""
    sets = {(how, tuple(keys)) for _, how, keys in d.keyed.values() if len(keys) > 1}
    parts = {k[:4] for _, keys in sets for k in keys if len(k) > 3}
    out = set()
    for a, r in rows.items():
        if a in count or r['paths'] != I.ME:
            continue
        names = set(b.names[a])
        if names & I.TYPES or any(n[:4] in parts for n in names) and any(I.bodykeys.holds(b, a, how, keys) for how, keys in sets):
            out.add(a)
    return out


def differ(saved):
    """The answers of effects.tsv (RE-001-node115-ownership-rules) that this table does not follow, each with a reason in differences.tsv."""
    listed = {a: r['here'] for r in I.read('differences.tsv') for a in r['starts'].split()}
    more, less = I.differences(saved)
    need({a for a, h in listed.items() if h == I.ME} == more and {a for a, h in listed.items() if h != I.ME} == less,
         'differences.tsv lists all %d functions on which effects.tsv and this table differ' % len(listed))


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
    now = d.table()
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    users = {int(x, 16) for x in summary.pop('users_of_owned_functions_without_a_window')}
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    need(I.weak(saved) == (I.HERE / 'weak.tsv').read_text(), 'weak.tsv is the counted functions whose owner nothing in the body shows')
    now_contested = I.contested(saved)
    print('note  other landed lists count %d of these functions too; contested.tsv %s' % (now_contested.count('\n') - 1, 'is up to date' if now_contested == (I.HERE / 'contested.tsv').read_text() else 'was made from an earlier state of those lists'))
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as evm')
    if (I.HERE / 'moved.tsv').is_file():
        by, moved = {r['start']: r for r in saved}, I.read('moved.tsv')
        need(all((r['new_owner'] == I.ME) == I.counted(by[r['start']]) and r['strength'] in ('strong', 'probable') for r in moved),
             'the decisions of this table still ask for each of the %d owner moves in moved.tsv' % len(moved))
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    count = {a for a, r in rows.items() if I.counted(r)}
    need(set(d.hand) <= set(rows), 'every hand decision is in the table')
    need({a for a in b.starts if a not in owners and a not in count and (b.callees[a] | b.takes[a]) & count} >= users and users <= set(rows),
         '%d functions without a window that use an owned one are decided' % len(users))
    left = [a for a, r in rows.items() if r['owner_on_main'].split('/')[0] == I.ME and a not in count]
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('R1', 'R2', 'R3') for a in left), 'a function that leaves evm and is reached from evm alone is library or base code, or shows a type of its own')
    writers = [a for a, k in d.keyed.items() if k[1] in ('written', 'packed') and a not in d.hand]
    need(all(d.paths(a)[0] == I.ME or rows[a]['strength'] == 'probable' for a in writers), '%d writers with a key set of an evm type are reached from evm alone, or are only probable' % len(writers))
    need(handlers(b, d), 'the 21 read precompile handlers are exactly the functions of the table at 0x646e4f8, which only the provider loads')
    differ(saved)
    need(not left_out(b, d, rows, count), 'no function that only evm reaches and that holds the whole key set or the name of an evm type is left out')
    need(left_out(b, d, rows, count - {0x2336270, 0x268d460, 0x44ef480}) == {0x2336270, 0x268d460, 0x44ef480}, 'control: three such functions are found when they are taken from the list')
    for a, home in LTHASH.items():
        need(lines_above(d, a) == {home}, '%#x is reached from %s alone' % (a, home))
    need(lines_above(d, 0x5b5de10) != {'l1/src/evm/evm_db.rs'}, 'control: a reader of another evm type is not reached from evm_db.rs alone')

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 100, 'control: without derive texts %d readers and writers of evm types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(0x3915d30) and d.core(0x3915d30), 'control: without Locations 0x3915d30 (l1/src/evm/) is not found')
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not Bare(broken, owners).core(0x275d6d0) and d.core(0x275d6d0), 'control: without the field names 0x275d6d0 is not a writer of Mempool')
    broken = copy.copy(b)
    broken.slots = {a: () for a in b.slots}
    need(not handlers(broken, d), 'control: without the slots of the table the read precompile handlers are refused')
    need(not I.bodykeys.holds(b, 0x1834e90, 'read', ['mempool', 'evm_db']) and not I.bodykeys.holds(b, 0x22ea250, 'packed', ['token', 'mempool'])
         and not I.bodykeys.holds(b, 0x22eb590, 'written', ['chainId', 'mempool']) and not I.bodykeys.holds(b, 0x22dc460, 'parts', ['maxFeePerBlobGas']), 'control: a key that the body does not have is not found, in all four ways')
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
    fields = M.rows_of('fields.tsv')
    again = collections.defaultdict(list)
    for r in fields:
        again[int(r[0], 16)].append((int(r[1]), int(r[2]), r[3], r[4]))
    need([r[:8] for r in M.F.table(b, M, again, {}, M.Cover([]))] == [r[:8] for r in fields], 'the destinations of %d open relocation fields are reproduced; %d sit on no operand' % (len(fields), sum(not r[6] for r in fields)))
    if again:
        a, rows = next(iter(again.items()))
        need(not M.F.table(b, M, {a: [(rows[0][0] + 1, *rows[0][1:])]}, {}, M.Cover([]))[0][6], 'control: a field moved by one byte sits on no operand')
    need([r[:5] for r in M.data_table(b, found[0], M.Cover([]))] == [r[:5] for r in data], '%d addresses in %s are reproduced' % (len(data), ', '.join(M.PARTS)))
    need([r[:4] for r in M.call_table(found[1], found[4], {})] == [r[:4] for r in calls], '%d called or referenced functions are reproduced' % len(calls))
    want = json.loads((I.HERE / 'measure.json').read_text())
    need(M.numbers(unwind, data, calls, fields, M.extras(found, data)) == want, 'measure.json follows from the four tables and the binary')
    live = {w[2]: w for w in M.windows()}
    bad = [r[1] for r in data if r[5] and not (r[5] in live and live[r[5]][0] <= int(r[1], 16) < live[r[5]][0] + live[r[5]][1])]
    need(not bad, 'every recorded data window is registered in this checkout and holds its address')
    fresh = {r[0]: r[2] for r in M.unwind_table(starts, b.size)}
    order = ['equal', 'padding', 'call-site-ranges', 'cfa-and-table', 'parts', 'no verdict']
    need(all(order.index(fresh[r[0]]) <= order.index(r[2]) for r in unwind), 'no unwind verdict of this checkout is worse than the recorded one; each `equal` is proved again from the binary')
    need(set(fresh) == {r[0] for r in unwind}, 'every owned function has an unwind row')

    # Corruption controls
    fewer = M.references(b, starts[1:])
    need([r[:4] for r in M.call_table(fewer[1], fewer[4], {})] != [r[:4] for r in calls], 'control: one missing function changes the call table')
    cut = [list(r) for r in data]
    cut[next(i for i, r in enumerate(cut) if r[5])][5] = ''
    need(M.numbers(unwind, cut, calls, fields, M.extras(found, cut)) != want, 'control: one missing data window changes the totals')
    worse = [list(r) for r in unwind]
    worse[0][2] = 'cfa-and-table'
    need(M.numbers(worse, data, calls, fields, M.extras(found, data)) != want, 'control: one changed unwind verdict changes the totals')
    need(collections.Counter(r[2] for r in unwind) == want['unwind'], 'the unwind totals add up to the owned functions')
