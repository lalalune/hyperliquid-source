"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, re, sys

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


# Reader with the derive text of the type -> the one-letter names that it accepts. The writers of one-letter names rest on these.
SHORT = {'EpochDelegation': (0x1842e30, 0x1a194f0, 'cem'), 'Delegation': (0x1b34080, 0x1b34080, 'tw'), 'CValidatorStake': (0x1f6ff40, 0x2773610, 'et'),
         'UserState': (0x19c3eb0, 0x19c3eb0, 'bl')}


def letters(b, d):
    for t, (reader, holder, want) in SHORT.items():
        joined = holder == reader or holder in b.callers[reader] or reader in d.users(holder)
        said = d.type_of[holder] == {t} or holder in d.hand and d.hand[holder][0] == I.ME and t in d.hand[holder][4]
        need(want in I.bodykeys.letters(b, reader) and joined and said, 'the reader %#x of %s accepts the one-letter names %s' % (reader, t, ' '.join(want)))


def category(b, d):
    """The readers of ProposalCategory hold no name; one call deeper stand the readers of its four variant names."""
    want = {'accelerated', 'constitutional', 'ecosystem', 'electoral'}
    for a, v in sorted(d.hand.items()):
        if v[4].startswith('reader of ProposalCategory'):
            need(any(want <= set(b.names[y]) for x in b.callees[a] for y in b.callees[x]), '%#x reaches the four variant names of ProposalCategory' % a)


def differ(saved):
    """The answers of effects.tsv (RE-001-node115-ownership-rules) that this table does not follow, each with a reason in differences.tsv."""
    listed = {}
    for r in I.read('differences.tsv'):
        for a in r['starts'].split():
            need(a not in listed, 'differences.tsv lists %s twice' % a)
            listed[a] = r['here']
    more, less = I.differences(saved)
    need({a for a, h in listed.items() if h == I.ME} == more and {a for a, h in listed.items() if h != I.ME} == less,
         'differences.tsv lists all %d functions on which effects.tsv and this table differ' % len(listed))


PACKET = re.compile(r'\bRE-\d{3}-[\w-]+')


def cited(texts=None):
    """Every packet that a table, a script or the README of this packet names, except in label_on_main, a shortened copy of the registry label -> where."""
    out = collections.defaultdict(set)
    if texts is None:
        texts = {p.name: p.read_text() for p in sorted(I.HERE.iterdir()) if p.suffix in ('.tsv', '.md', '.py', '.json') and p.name != 'inventory.tsv'}
        texts['inventory.tsv'] = '\n'.join(r['evidence'] for r in I.read('inventory.tsv'))
    for name, body in texts.items():
        for x in PACKET.findall(body):
            if x[-1] != '-':  # a stem in a script
                out[x].add(name)
    return out


def absent(found):
    return sorted(x for x in found if not (I.ROOT / 'research/work-items' / x).is_dir())


def citations():
    found = cited()
    gone = absent(found)
    need(not gone, 'every one of the %d packets that this packet cites exists%s' % (len(found), ''.join('; %s in %s' % (x, ' '.join(sorted(found[x]))) for x in gone)))
    wrong = 'RE-001-node115-' + 'action-dispatch-binary-inventory'  # the citation of the version before; the packet has the number RE-010
    need(absent(cited({'decisions.tsv': 'Decided by ' + wrong + ', which counts it'})) == [wrong], 'control: the wrong packet name of the version before is refused')


def main():
    citations()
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
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as staking')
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
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('R1', 'R2', 'R3', 'R4') for a in left), 'a function that leaves staking and is reached from staking alone is library or base code, or shows a type or a receiver of its own')
    need(all(d.paths(a)[0] == I.ME for a, k in d.keyed.items() if k[1] in ('written', 'packed')), '%d writers with a key set of a staking type are reached from staking alone' % sum(k[1] in ('written', 'packed') for k in d.keyed.values()))
    letters(b, d)
    category(b, d)
    differ(saved)

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 100, 'control: without derive texts %d readers and writers of staking types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(0x3c3c260) and d.core(0x3c3c260), 'control: without Locations 0x3c3c260 (l1/src/c_staking/jailing.rs) is not found')
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not Bare(broken, owners).core(0x25d9810) and d.core(0x25d9810), 'control: without the field names 0x25d9810 is not a writer of StakingLink')
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[0x3c322c0] = b.callers[0x3c322c0] | {0x3efb050, 0x2bdf8f0}
    try:
        I.Decider(broken, owners).decide(0x3c322c0)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('0x3c322c0' in str(x), 'control: a caller from another component makes a hand decision fail: ' + str(x))
    need(not I.bodykeys.holds(b, 0x1833be0, 'read', ['initial_round', 'round_to_vam']) and not I.bodykeys.holds(b, 0x2c78880, 'written', ['c', 'm', 'x'])
         and not I.bodykeys.holds(b, 0x2d461a0, 'packed', ['vas', 'qsg']) and not I.bodykeys.holds(b, 0x1837000, 'parts', ['n_kept']), 'control: a key that the body does not have is not found, in all four ways')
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
