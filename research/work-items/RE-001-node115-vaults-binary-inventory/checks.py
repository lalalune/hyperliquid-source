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
    rows_by = {r['start']: r for r in saved}
    d = I.Decider(b, owners)
    keep = [[r[k] for k in I.KEY] for r in saved]
    now = d.table()
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    users = {int(x, 16) for x in summary.pop('users_of_owned_functions_without_a_window')}
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    moved = I.read('moved.tsv')
    need(all((r['new_owner'] == 'vaults') == I.counted(rows_by[r['start']]) and r['strength'] in ('strong', 'probable') for r in moved),
         'the decisions of this table still ask for each of the %d owner moves in moved.tsv' % len(moved))
    need(I.weak(saved) == (I.HERE / 'weak.tsv').read_text(), 'weak.tsv is the counted functions whose owner nothing in the body shows')
    need(all(r['decision'] != 'vaults' or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as vaults')
    need(all(r['decision'] != 'undecided' or 'decides it' in r['evidence'] for r in saved), 'every undecided function names what would decide it')
    rows = {int(r['start'], 16): r for r in saved}
    count = {a for a, r in rows.items() if I.counted(r)}
    need(set(d.hand) <= set(rows), 'every hand decision is in the table')
    need({a for a in b.starts if a not in owners and a not in count and (b.callees[a] | b.takes[a]) & count} >= users and users <= set(rows),
         '%d functions without a window that use an owned one are decided' % len(users))
    left = [a for a, r in rows.items() if r['owner_on_main'].split('/')[0] == 'vaults' and a not in count]
    need(all(d.paths(a)[0] != 'vaults' or rows[a]['rule'] in ('R2', 'R3') for a in left), 'a function that leaves vaults and is reached from vaults alone is library or base code')
    two = [a for a in b.starts if {'D', 'U'} <= set(b.names[a]) and d.own(a).startswith('uses the names of VaultSpotMode')]
    need(all(d.paths(a)[1] <= {I.VOTE} for a in two), '%d functions hold the variant names D and U; every path up from them first meets vaults or VoteGlobalVaultModification' % len(two))
    differ(b, d, saved)
    need(all(d.paths(a)[0] == 'vaults' for a in d.state), 'the %d readers of a UserState with 4 elements are reached from vaults alone' % len(d.state))

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == 'vaults' and not e.core(a)]
    need(len(lost) > 30, 'control: without derive texts %d readers and writers of vault types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(0x44a97b0) and d.core(0x44a97b0), 'control: without Locations 0x44a97b0 (Vault::distribute) is not found')
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not I.Decider(broken, owners).core(0x276ef80) and d.core(0x276ef80), 'control: without the field names 0x276ef80 is not a writer of ParentVaultState')
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[0x3694920] = b.callers[0x3694920] | {0x3efb050, 0x2bdf8f0}
    try:
        I.Decider(broken, owners).decide(0x3694920)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('0x3694920' in str(x), 'control: a caller from another component makes a hand decision fail: ' + str(x))
    need(not I.bodykeys.holds(b, 0x18030a0, 'read', ['vault_entry_time', 'lockup_duration']) and not I.bodykeys.holds(b, 0x274bfc0, 'written', ['n', 's', 'x']),
         'control: a key that the body does not have is not found')
    changed = [dict(r) for r in saved]
    changed[next(i for i, r in enumerate(changed) if I.counted(r))]['decision'] = 'library'
    need(I.summarize(changed) != summary, 'control: one changed decision changes the count')
    need(now[1:] != keep, 'control: a dropped row is noticed')


def differ(b, d, saved):
    """The answers of effects.tsv (RE-001-node115-ownership-rules) that this table does not follow, each with a reason in differences.tsv."""
    listed = {}
    for r in I.read('differences.tsv'):
        for a in r['starts'].split():
            listed[a] = r['here']
    more, less = I.differences(saved)
    need({a for a, h in listed.items() if h == 'vaults'} == more and {a for a, h in listed.items() if h != 'vaults'} == less,
         'differences.tsv lists all %d functions on which effects.tsv and this table differ' % len(listed))
    # visit_enum of a unit enum: 24 bodies are equal down to their callees, but the callees of these hold the variant names
    spot, other = [], []
    twin = b.row[0x2861470].twin
    for a in b.starts:
        if b.row[a].twin == twin:
            below = set().union(*(b.callees[c] for c in b.callees[a]))
            (spot if any({'D', 'U'} <= set(b.names[c]) for c in below) else other).append('%#x' % a)
    mine = {r['start'] for r in saved if I.counted(r)}
    need(len(spot) == 3 and len(other) == 21 and set(spot) <= mine and not set(other) & mine and all(int(a, 16) in d.hand for a in spot),
         '%d copies of the visit_enum 0x2861470 reach the names D and U and are owned; %d reach the names of another enum and are not' % (len(spot), len(other)))


def measured():
    import measure as M
    b, starts = I.features.Binary(), M.owned()
    extra = 0
    for a in starts:
        mine = collections.defaultdict(set)
        for _, to, prefix in M.decode(b, a):
            mine[to].add(prefix)
        scan = {x[2] for x in b.row[a].calls} | {x[2] for x in b.row[a].refs}
        if not scan <= set(mine):
            need(False, 'scan.py finds an address that measure.py misses in %#x' % a)
        more = set(mine) - scan
        extra += len(more)
        if not all(mine[to] == {True} for to in more):
            need(False, 'an address of %#x that scan.py misses comes from an instruction without a 0x66 prefix' % a)
    need(extra == 0, 'the two decodes of the %d owned functions agree on every branch and rip-relative operand' % len(starts))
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
