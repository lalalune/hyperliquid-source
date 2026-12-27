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


# Reader of the type (by its derive or expecting text) -> the one-letter names that it holds. The writers of one-letter names in keys.tsv rest on these.
SHORT = {'OraclePx': (0x40be8a0, 'upd'), 'UserBalance': (0x408f330, 'the'), 'ReferenceOracleConfig': (0x4071c00, 'mnrkc')}


def letters(b, d):
    for t, (reader, want) in SHORT.items():
        got = set(b.names[reader]) | {c for x in I.bodykeys.letters(b, reader) for c in x}
        said = d.type_of[reader] | set().union(*(d.type_of[e] for e in d.expects.get(reader, ())))
        need(set(want) <= got and said == {t}, 'the reader %#x of %s holds the one-letter names %s' % (reader, t, ' '.join(want)))


ASSETS = I.ROOT / 'research/work-items/RE-001-node115-assets-binary-inventory'


def states(b, d):
    """receivers.tsv: the state that each function works on, followed in the binary with receiver.py and state.py of the assets inventory. Its state.tsv holds the callers."""
    sys.path.append(str(ASSETS))
    import receiver, state  # noqa: E401
    known = {(a, g): (kind, how, other) for a, g, kind, how, other in state.rows()}
    mine = {(a, arg): (kind, how, int(other or '0', 16)) for a, (kind, arg, how, other) in d.state.items()}
    known |= mine
    basis = state.common(b, known)
    bad = ['%#x' % a for a, g in mine if g not in ('rdi', 'rsi') or not state.shows(b, known, basis, a, g) or not state.first(b, a, g)]
    need(mine and not bad and state.grounded(known) and {k for k, _, _ in mine.values()} <= {'Clearinghouse', 'SpotClearinghouse'},
         '%d functions of receivers.tsv (28 of them proved by the assets list, 13 found here) work on Clearinghouse or SpotClearinghouse, their first argument %s' % (len(mine), ' '.join(bad)))
    a, g = next(k for k, v in mine.items() if v[1] == 'from')
    broken = {**known, (a, g): ('SpotMeta' if mine[a, g][0] == 'Clearinghouse' else 'Clearinghouse', 'from', mine[a, g][2])}
    need(not state.shows(b, broken, basis, a, g), 'control: %#x with the other state is refused' % a)


HELD_NAMES = {'PerpData': 'l n p s P', 'BackstopLiquidatorTokenParams': 'p P c', 'RawMarginTier': 'lowerBound maxLeverage', 'RawMarginTable': 'description marginTiers',
              'ScalarUpdates': 'usdtUsdcPx nativePx', 'ReferenceOracleScalar': 'usdtUsdcPx nativePx', 'ReferenceOracleMode': 'e a d', 'RawLeverage': 'RawLeverage',
              'MarginTableId': 'MarginTableId', 'OracleKindMap': 'OracleKindMap Oracle ReferenceOracle'}
# Type name and variant names that one function passes together: this ties the names to the type.
PASSED = {0x27bf360: ('ReferenceOracleScalar', 'usdtUsdcPx nativePx'), 0x22a9af0: ('ReferenceOracleMode', 'e a d')}


def has(b, a, name):
    """The body holds the name: as a text or name list, or as a MessagePack string stored in pieces."""
    return name in b.names[a] or name in I.bodykeys.written(b, a) or len(name) > 3 and I.bodykeys.packed(b, a, name)


def by_names(b, d):
    """The hand decisions that rest on a set of names: each body holds all of them."""
    for t, names in HELD_NAMES.items():
        mine = [a for a, v in d.hand.items() if re.search(r'\b%s\b' % t, v[4])]
        bad = ['%#x' % a for a in mine if not all(has(b, a, n) for n in names.split())]
        need(mine and not bad, '%d hand decisions: the bodies hold the names %s of %s %s' % (len(mine), names, t, ' '.join(bad)))
    need(all(t in I.bodykeys.written(b, a) and tuple(n.split()) == tuple(x for x in b.names[a] if x in n.split()) for a, (t, n) in PASSED.items()),
         '%d functions pass a type name together with its variant names' % len(PASSED))
    need(not has(b, 0x2751c50, 'lowerBound') and not has(b, 0x2751d30, 'lowerBound'), 'control: a name that the body does not hold is refused')


def differ(saved):
    """The strong and probable answers of RE-001-node115-ownership-rules that this table does not follow, each with a reason in differences.tsv."""
    listed = {}
    for r in I.read('differences.tsv'):
        for a in r['starts'].split():
            need(a not in listed, 'differences.tsv lists %s twice' % a)
            listed[a] = r['here']
    more, less = I.differences(saved)
    need({a for a, h in listed.items() if h == I.ME} == more and {a for a, h in listed.items() if h != I.ME} == less,
         'differences.tsv lists all %d functions on which the published answers and this table differ' % len(listed))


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
    d.extra = {int(x, 16) for x in json.loads((I.HERE / 'summary.json').read_text())['users_of_owned_functions_without_a_window']}
    now = d.table()
    need(now == keep, '%d decisions are reproduced from the binary, decisions.tsv and the recorded owners' % len(now))
    summary = json.loads((I.HERE / 'summary.json').read_text())
    users = {int(x, 16) for x in summary.pop('users_of_owned_functions_without_a_window')}
    need(I.summarize(saved) == summary, 'summary.json follows from inventory.tsv')
    need(I.still_open(saved) == (I.HERE / 'open.tsv').read_text(), 'open.tsv is the owned functions without an exact or relocation-qualified window')
    need(I.moves(saved) == (I.HERE / 'moves.tsv').read_text(), 'moves.tsv follows from inventory.tsv')
    need(I.weak(saved) == (I.HERE / 'weak.tsv').read_text(), 'weak.tsv is the counted functions whose owner the rules cannot read from the body')
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as risk')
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
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('R1', 'R2', 'R3') for a in left), 'a function that leaves risk and is reached from risk alone is library or base code, or shows a type of its own')
    way = collections.Counter(d.paths(a)[0] for a in d.keyed)
    size = {b.size[a] for a in d.keyed if d.paths(a)[0] == I.ME}
    need(all(d.paths(a)[0] in (I.ME, 'mixed') or b.size[a] in size for a in d.keyed),
         '%d writers with a key set of a risk type: users %s; each one with other users has a copy of the same size that risk reaches' % (len(d.keyed), dict(way)))
    letters(b, d)
    states(b, d)
    by_names(b, d)
    differ(saved)

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 100, 'control: without derive texts %d readers and writers of risk types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('every Location is in ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 20, 'control: without Locations %d functions are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not Bare(broken, owners).core(0x2d142b0) and d.core(0x2d142b0), 'control: without the field names 0x2d142b0 is not a field visitor of Oracle')
    e = I.Decider(b, owners)
    e.ruled = {}
    lost = [a for a in d.ruled if d.ruled[a][0] == I.ME and not e.core(a)]
    need(len(lost) > 5, 'control: %d functions rest on a published answer alone' % len(lost))
    e.ruled = {0x5b810d0: (I.ME, 'P', 'strong', 'invented', '')}
    need(not d.core(0x5b810d0) and e.core(0x5b810d0), 'control: an invented answer changes the decision of 0x5b810d0')
    try:
        e.hand = {0x3c13960: (I.ME, I.ME, 'R1', 'strong', '')}
        e.decide(0x3c13960)
        need(False, 'control: a hand decision with a wrong call graph is refused')
    except SystemExit as x:
        need('0x3c13960' in str(x), 'control: a hand decision with a wrong call graph is refused: ' + str(x))
    need(not I.bodykeys.holds(b, 0x3c00230, 'written', ['t', 'h', 'z']), 'control: a key that the body does not have is not found')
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
