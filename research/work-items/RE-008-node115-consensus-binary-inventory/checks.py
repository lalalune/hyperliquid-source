"""Checks behind `inventory.py --check` and `measure.py --check`. Every control changes one input and must change the answer."""
import collections, copy, json, sys

import inventory as I


TABLES = {  # derived Debug of a fieldless enum: function -> the first names of the table it loads
    0x2d48550: 'CertifiedTwoChain CommitTx CommitBlock VoteTx VoteBlock Propose', 0x29af600: 'Ip Ipv4 Ipv6 Socket SocketV4 SocketV6',
    0x2a8d920: 'InactiveStreamId UnexpectedFrameType PayloadTooBig', 0x2e4eed0: 'InvalidUriChar InvalidScheme InvalidAuthority'}
TABLES |= dict.fromkeys((0x2c7c710, 0x44db560, 0x5a2e0b0, 0x5bdb080), 'Basic MemoryLimit Memory Precompile InvalidOperand ReentrancySentry')
TEXTS = {  # function -> a text that one of its operands reaches
    0x232b210: b'core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>', 0x232b370: b'core::option::Option<node::consensus::types::Qc>',
    0x4e05020: b'core::option::Option<node::consensus::rpc::RpcResponse>', 0x4e05180: b'core::option::Option<node::consensus::types::Qc>',
    0x292c660: b'\nValidator(', 0x57d15e0: b'\nValidator(', 0x581f7a0: b'\nValidator(', 0x269f210: b'Cloid', 0x5380120: b'Cloid'}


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


def differ(saved):
    """The answers of effects.tsv (RE-001-node115-ownership-rules) that this table does not follow, each with a reason in differences.tsv."""
    listed = {a: r['here'] for r in I.read('differences.tsv') for a in r['starts'].split()}
    more, less = I.differences(saved)
    need({a for a, h in listed.items() if h == I.ME} == more and {a for a, h in listed.items() if h != I.ME} == less,
         'differences.tsv lists all %d functions on which effects.tsv and this table differ' % len(listed))


def named(b, a):
    """The names of the table of a derived Debug body: lengths in .rodata and pointers in .data.rel.ro, as many as TABLES asks for."""
    im = b.image
    lengths = next(x[2] for x in b.row[a].refs if im.inside('.rodata', x[2]))
    texts = next(x[2] for x in b.row[a].refs if im.inside('.data.rel.ro', x[2]))
    n = len(TABLES[a].split())
    return ' '.join(im.read('.rodata', im.relative[texts + 8 * k], int.from_bytes(im.read('.rodata', lengths + 8 * k, 8), 'little')).decode() for k in range(n))


def by_hand(b, d, saved):
    """The decisions made by reading in the review: what each body shows, tested in the body."""
    import importlib.util
    import capstone
    place = I.ROOT / 'research/work-items/RE-001-node115-ownership-rules/check.py'
    spec = importlib.util.spec_from_file_location('ownership_rules_check', place)
    library = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(library)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    glue = [a for a, v in d.hand.items() if v[2] == 'R2' and a not in TABLES]
    body = lambda a: b.image.read('.text', a, b.size[a])  # noqa: E731
    bad = [hex(a) for a in glue if library.glue_error(md, body(a), a) or b.types[a] or b.first_party(a)]
    need(glue and not bad, '%d bodies decided as drop code take one pointer and hold no type and no first-party line %s' % (len(glue), ' '.join(bad)))
    count = {int(r['start'], 16) for r in saved if I.counted(r)}

    def foreign(starts):
        """Functions below these that are counted here, hold a type, or hold a first-party line outside base/."""
        seen, queue = set(starts), list(starts)
        while queue:
            for c in b.callees[queue.pop()] - seen:
                seen.add(c)
                queue.append(c)
        below = seen - set(starts)
        return {a for a in below if a in count or b.types[a] or any(not x[0].startswith('base/') for x in b.first_party(a))}, len(below)
    found, size = foreign(glue)
    need(not found, 'none of the %d functions below them is counted here, holds a type or holds a first-party line outside base/ %s' % (size, ' '.join(map(hex, sorted(found)[:5]))))
    need(len(foreign([0x2e07a00])[0]) > 3, 'control: below the vote handler 0x2e07a00 there are such functions')
    need(all(named(b, a) == TABLES[a] for a in TABLES), 'the tables of %d Debug bodies hold the names that decisions.tsv states' % len(TABLES))
    shown = lambda a, t: any(b.image.inside('.rodata', x[2], len(t)) and b.image.read('.rodata', x[2], len(t)) == t for x in b.row[a].refs)  # noqa: E731
    need(all(shown(a, t) for a, t in TEXTS.items()) and not shown(0x4301aa0, b'\nValidator('), '%d bodies refer to the type name that decisions.tsv states; 0x4301aa0 names User, not Validator' % len(TEXTS))
    chain = (0x2e13c40, 0x2e46bf0, 0x25ab010, 0x254ee40, 0x2785e50, 0x25bb0a0, 0x2785fa0)
    need(all(b.callers[to] == {of} for of, to in zip(chain, chain[1:])) and 'heartbeat_statuses' in b.names[0x2e46bf0] and d.own(0x2e13c40).startswith('uses the names of ConsensusStatus'),
         'only ConsensusStatus 0x2e13c40 reaches 0x2785e50, through heartbeat_statuses, and only that one reaches 0x2785fa0')


def answered(saved):
    """The strong and probable answers of the two answer tables of the ownership rules."""
    import csv
    here = {r['start']: I.counted(r) for r in saved}
    bad, seen = [], 0
    for name in ('answers.tsv', 'answers-round-3.tsv'):
        with (I.ROOT / 'research/work-items/RE-001-node115-ownership-rules' / name).open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                if r['strength'] != 'weak' and r['answer'] != 'open' and r['address'] in here:
                    seen += 1
                    if here[r['address']] != (r['owner_under_rules'] == I.ME):
                        bad.append(r['address'])
    need(not bad, 'the table follows all %d decided answers of answers.tsv and answers-round-3.tsv on its functions %s' % (seen, ' '.join(bad)))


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
    need(all(r['decision'] != I.ME or r['strength'] in ('strong', 'probable') for r in saved), 'no weak row is decided as consensus')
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
    need(all(d.paths(a)[0] != I.ME or rows[a]['rule'] in ('R1', 'R2', 'R3') for a in left), 'a function that leaves consensus and is reached from consensus alone is library or base code, or shows a type of its own')
    differ(saved)
    answered(saved)
    by_hand(b, d, saved)

    # Corruption controls
    broken = copy.copy(b)
    broken.types = {a: () for a in b.types}
    e = I.Decider(broken, owners)
    lost = [a for a, r in rows.items() if r['evidence'].startswith('names ') and r['decision'] == I.ME and not e.core(a)]
    need(len(lost) > 10, 'control: without derive texts %d readers and writers of consensus types are no longer found' % len(lost))
    broken = copy.copy(b)
    broken.locations = {a: () for a in b.locations}
    need(not I.Decider(broken, owners).core(0x4ec7ff0) and d.core(0x4ec7ff0), 'control: without Locations 0x4ec7ff0 (node/src/consensus/liner.rs) is not found')
    broken = copy.copy(b)
    broken.names = {a: () for a in b.names}
    need(not Bare(broken, owners).core(0x5966290) and d.core(0x5966290), 'control: without the field names 0x5966290 is not the Debug of Tc')
    broken = copy.copy(b)
    broken.callers = copy.copy(b.callers)
    broken.callers[0x2e20050] = b.callers[0x2e20050] | {0x3efb050}
    try:
        I.Decider(broken, owners).decide(0x2e20050)
        need(False, 'control: a caller from another component is refused')
    except SystemExit as x:
        need('0x2e20050' in str(x), 'control: a caller from another component makes a hand decision fail: ' + str(x))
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
