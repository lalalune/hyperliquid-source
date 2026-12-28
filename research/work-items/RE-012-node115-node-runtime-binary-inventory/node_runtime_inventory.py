#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to node-runtime. See README.md.

  node_runtime_inventory.py --write    inventory.tsv, open.tsv, undecided.tsv, weak.tsv, moves.tsv and summary.json (owner and compare state from
                                      the registry), then the tables of node_runtime_measure.py
  node_runtime_inventory.py --check    decide again from the binary and compare; checks and corruption controls

The rules (R1 to R7) are those of RE-001-node115-ownership-rules. A weak row never changes an owner. The binary is read as data and never run.
"""
import collections, csv, json, re, sys  # noqa: E401
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import facts  # noqa: E402

ROOT, ITEMS = facts.ROOT, facts.ITEMS
ME = 'node-runtime'
CORE = 'foundation/rust-core'
FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')
LIBRARY_TAG = 'library'
# (type, strength, names that the body uses together, names that show an outer type)
KEYS = [('VisorTimeLock', 'strong', {'seen_time', 'binary_hash', 'socially_verified'}, set()), ('GossipConfigInner', 'strong', {'root_node_ips', 'try_new_peers'}, set()),
        ('Hardfork', 'probable', {'version', 'round'}, {'hardfork'})]
COLUMNS = 'start end bytes decision rule strength evidence users_owned_by owner_on_main compare_state window'.split()
KEEP = COLUMNS[:8]


def read(path):
    with (path if isinstance(path, Path) else HERE / path).open(newline='') as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def published():
    """address -> (owner, rule, strength, file, evidence): the answers of the ownership rules that decide something about node-runtime."""
    out, base = {}, ITEMS / 'RE-001-node115-ownership-rules'
    for name in ('effects.tsv', 'answers.tsv', 'answers-round-3.tsv'):
        for r in read(base / name):
            if r['strength'] in ('strong', 'probable') and r['owner_under_rules'] != 'undecided':
                out[int(r['address'], 16)] = (r['owner_under_rules'], r['rule'], r['strength'], name, r.get('evidence') or r.get('reason') or 'published answer')
    return out


def type_owners():
    """type -> (owner, strength). A type owner that rests on a layer, split, payload or holder is probable."""
    out = {}
    for r in read(ITEMS / 'RE-001-node115-function-owners/type-owners.tsv'):
        if r['owner'].startswith('component:'):
            out[r['type']] = (r['owner'].removeprefix('component:'), 'strong' if r['basis'] in ('reviewed', 'file') else 'probable')
    for r in read(ITEMS / 'RE-001-node115-ownership-rules/types.tsv'):
        out[r['type']] = (r['owner'], r['strength'])
    return out


def travelling():
    return {(r['file'], int(r['line'])) for r in read(ITEMS / 'RE-001-node115-ownership-rules/travelling-lines.tsv')}


def double_listed():
    """The functions that the review of doubly listed functions leaves undecided."""
    return {int(r['start'], 16) for r in read(ITEMS / 'RE-001-i11362-double-listed-owners/decisions.tsv') if r['owner'] == 'undecided'}


def by_hand():
    """start -> row of decisions.tsv: functions decided by reading; `shows` is what node_runtime_checks.py tests in the body."""
    return {int(r['start'], 16): r for r in read('decisions.tsv')}


def keyed(names):
    return next(((t, strength, keys) for t, strength, keys, outer in KEYS if keys <= names and not outer & names), None)


class Decider:
    def __init__(self, f, owners):
        """owners: start -> owner on main. Only the default owner is taken from it, never the evidence."""
        self.f, self.owners = f, owners
        self.published, self.type_owner, self.travel = published(), type_owners(), travelling()
        self.old = {int(r['start_va'], 16) for r in read(ITEMS / 'RE-012-node115-node-runtime-function-inventory/inventory.tsv')}
        self.done = {}
        self.reviewed, self.hand = double_listed(), by_hand()

    def lines(self, a):
        return sorted({x[:2] for x in self.f.locations.get(a, ()) if FIRST.match(x[0])})

    def node_lines(self, a):
        """Lines of node/src outside consensus/, and lines of node/src/consensus/; lines that travel with inlined code are left out."""
        own = [x for x in self.lines(a) if x[0].startswith('node/src/') and x not in self.travel]
        return [x for x in own if not x[0].startswith('node/src/consensus/')], [x for x in own if x[0].startswith('node/src/consensus/')]

    def glue(self, a):
        """Equal bodies get equal answers: the published drop glue with this masked body, if every published answer for the body is that."""
        said = {self.published[x][0] for x in self.f.same[self.f.twin[a]] if x in self.published}
        return [x for x in self.f.same[self.f.twin[a]] if x in self.published] if said == {CORE} else []

    def decide(self, a):
        if a not in self.done:
            self.done[a] = self._decide(a)
        return self.done[a]

    def _decide(self, a):
        owner = self.owners.get(a, '')
        show = lambda rows: ' '.join('%s:%d' % x for x in rows[:4]) + (' and %d more' % (len(rows) - 4) if len(rows) > 4 else '')  # noqa: E731
        mine, voting = self.node_lines(a)
        if owner.startswith(ME + '/') and mine and not voting:
            return ME, 'R2b', 'probable', 'registered as a copy of library code (%s), with a closure of node inlined: own lines %s' % (owner, show(mine))
        if owner.startswith(ME + '/'):
            return LIBRARY_TAG, 'R2', 'probable', 'registered as a copy of library code (%s); not counted as code of node-runtime' % owner
        if a in self.published:
            to, rule, strength, name, why = self.published[a]
            return ME if to == ME else 'other:' + to, rule, strength, '%s of RE-001-node115-ownership-rules: %s' % (name, why)
        if a in self.hand:
            r = self.hand[a]
            return r['decision'], r['rule'], r['strength'], 'decisions.tsv: ' + r['evidence']
        if a in self.reviewed:
            return 'undecided', 'R7', 'weak', 'RE-001-i11362-double-listed-owners: lines of several components, no ruling yet. A ruling on inlined #[track_caller] lines decides it'
        types = {t.split('::')[0] for t in self.f.types.get(a, ())}
        found = {self.type_owner[t][0] for t in types if t in self.type_owner}
        if types and len(found) == 1 and all(t in self.type_owner for t in types):
            to, strength = found.pop(), 'strong' if all(self.type_owner[t][1] in ('strong', 'reviewed') for t in types) else 'probable'
            if to != 'undecided' and strength != 'weak':
                return ME if to == ME else 'other:' + to, 'R1', strength, 'derive text names ' + ' '.join(sorted(types))
        if mine and not voting:
            rest = [x for x in self.lines(a) if not x[0].startswith('node/src/')]
            if not rest:
                return ME, 'R5a', 'strong', 'own lines ' + show(mine)
            return ME, 'R5a', 'probable', 'own lines %s; its other lines are in %s, crates that node uses and that do not use node' % (show(mine), ' '.join(sorted({x[0].split('/')[0] for x in rest})))
        same = self.glue(a)
        if same and owner == ME:
            return 'other:' + CORE, 'R2', 'strong', 'same masked body as the published drop glue ' + ' '.join('%#x' % x for x in same[:3])
        if key := keyed(set(self.f.names.get(a, ()))):
            return ME, 'R1', key[1], 'holds the field names of %s: %s' % (key[0], ' '.join(sorted(key[2])))
        if mine and voting:
            return 'undecided', 'R5a', 'weak', 'own lines of both sides of the node crate: %s; %s. A type of the future, or its source file, decides it' % (show(mine), show(voting))
        if owner == ME:
            return 'undecided', 'R7', 'weak', 'nothing in the body shows its owner, so it stays as on main. A type, key set or Location decides it'
        if owner:
            return 'other:' + owner, 'R7', 'weak', 'no evidence for node-runtime in the body; it stays as on main'
        lines = self.lines(a)
        return 'undecided', 'R7', 'weak', 'no registered window; ' + ('lines ' + show(lines) if lines else 'no type, name or first-party line') + '. A type, key set or Location decides it'

    def population(self):
        f = self.f
        registered = {a for a, o in self.owners.items() if o.split('/')[0] == ME}
        own = {a for a in f.locations if any(self.node_lines(a))} & {a for a in f.locations if self.node_lines(a)[0]}
        typed = {a for a, ts in f.types.items() if any(self.type_owner.get(t.split('::')[0], ('',))[0] == ME for t in ts)}
        named = {a for a, n in f.names.items() if keyed(set(n))}
        said = {a for a, v in self.published.items() if v[0] == ME}
        core = registered | own | typed | named | said | set(self.hand)
        near = {a for a in f.starts if a not in self.owners and (f.users[a] & core or core & (set(f.callees.get(a, ())) | set(f.takes.get(a, ()))))}
        return {a for a in core | near | self.old if a in f.end}

    def side(self, a):
        """The owners of the functions that use it."""
        c = collections.Counter(self.owners.get(u) or 'no window' for u in self.f.users[a])
        return ' '.join('%s:%d' % (k.replace(' ', '-'), n) for k, n in c.most_common(4))

    def table(self):
        return [['%#x' % a, '%#x' % self.f.end[a], str(self.f.size[a]), *map(lambda s: re.sub(r'\s+', ' ', s), self.decide(a)), self.side(a)] for a in sorted(self.population())]


def registry():
    """-> {start: row}, index; without the evidence digests, which only states() needs."""
    index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    out = {}
    for path in [None] + index['shards']:
        for w in (index['windows'] if path is None else json.loads((ROOT / path).read_text(encoding="utf-8"))['windows']):
            if w.get('target') == 'node115':
                out[w['start']] = w
    return out, index


def owner_of(w):
    return w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')


def states(windows, index):
    """The verdict of tools/byte_progress.py on these windows only. It keeps rows with another extent apart; they have no verdict here."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress

    def paths(v):
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            yield from paths(x)
        if isinstance(v, str) and v in index['evidence_sha256']:
            yield v
    wanted = {p for w in windows for p in paths({k: v for k, v in w.items() if k != 'prior_candidate'})}
    small = {k: v for k, v in index.items() if k not in ('windows', 'shards', 'data_windows', 'evidence_sha256')}
    small.update(windows=windows, evidence_sha256={p: index['evidence_sha256'][p] for p in sorted(wanted)})
    path = ROOT / 'work/node-runtime-binary-inventory/windows.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(small), encoding="utf-8")
    components = json.loads((ROOT / 'research/components.json').read_text(encoding="utf-8"))['components']
    full, empty = byte_progress.load_registry, {'schema_version': 1, 'windows': [], 'data_windows': [], 'evidence_sha256': {}, 'targets': {}}
    byte_progress.load_registry = lambda root, p='': full(root, p) if 'data-windows' not in str(p) else empty
    try:
        rows = byte_progress.load_coverage(ROOT, str(path.relative_to(ROOT)), components)['windows']
    finally:
        byte_progress.load_registry = full
        path.unlink()
    return {r['start']: 'raw-equal' if r['raw_equal'] else 'relocation-qualified' if r['relocation_qualified'] else 'unmatched' for r in rows}


def counted(r):
    """In the list: shown to be node-runtime, or registered there without anything that shows an owner (weak.tsv)."""
    return r['decision'] == ME or r['decision'] == 'undecided' and r['owner_on_main'] == ME


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def part(rows):
    return {'functions': len(rows), 'bytes': sum(int(r['bytes']) for r in rows)}


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'] == ME]
    tagged = [r for r in rows if r['owner_on_main'].startswith(ME + '/')]
    left, new = [r for r in mine if not counted(r)], [r for r in count if r['owner_on_main'] and r['owner_on_main'] != ME]
    return {'target_sha256': facts.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count) | {'states': {k: part([r for r in count if r['compare_state'] == k]) for k in sorted({r['compare_state'] for r in count})},
                                    'strength': {k: part([r for r in count if r['strength'] == k]) for k in ('strong', 'probable', 'weak')}},
            'owned_without_a_window': [r['start'] for r in count if r['compare_state'] == 'none'],
            'registered_under_node_runtime': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_with_a_library_tag_not_counted': part(tagged) | {'states': group(tagged, 'compare_state')},
            'registered_under_node_runtime_not_owned': part(left) | {'decisions': group(left, 'decision')},
            'owned_but_registered_elsewhere': part(new) | {'owners': group(new, 'owner_on_main')},
            'undecided_without_a_window': part([r for r in rows if r['decision'] == 'undecided' and not r['owner_on_main']])}


def pick(rows, columns):
    return text(columns, [[r[k] for k in columns] for r in rows])


def tables(rows):
    """name -> text of every table that follows from inventory.tsv"""
    big = lambda r: (-int(r['bytes']), int(r['start'], 16))  # noqa: E731
    move = [[r['start'], r['bytes'], r['owner_on_main'], ME if counted(r) else r['decision'].removeprefix('other:'), r['rule'], r['strength'], r['evidence']]
            for r in rows if r['owner_on_main'] and counted(r) != (r['owner_on_main'] == ME) and r['decision'] != LIBRARY_TAG
            and r['strength'] in ('strong', 'probable')]
    return {'open.tsv': pick(sorted((r for r in rows if counted(r) and r['compare_state'] != 'raw-equal'), key=big), ['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'strength', 'evidence']),
            'undecided.tsv': pick(sorted((r for r in rows if r['decision'] == 'undecided' and not r['owner_on_main']), key=big), ['start', 'end', 'bytes', 'users_owned_by', 'evidence']),
            'weak.tsv': pick([r for r in rows if counted(r) and r['strength'] == 'weak'], ['start', 'bytes', 'compare_state', 'window']),
            'moves.tsv': text('start bytes owner_on_main proposed rule strength evidence'.split(), move),
            'summary.json': json.dumps(summarize(rows), indent=2) + '\n'}


def write():
    windows, index = registry()
    f = facts.Facts()
    d = Decider(f, {a: owner_of(w) for a, w in windows.items()})
    rows = d.table()
    have = [windows[int(r[0], 16)] for r in rows if int(r[0], 16) in windows]
    state = states(have, index)
    for r in rows:
        a = int(r[0], 16)
        w = windows.get(a)
        # A window that does not end with the function compares other bytes than the function has.
        r += [owner_of(w), state.get(a, 'extent-mismatch') if w['end'] == f.end[a] else 'extent-mismatch', w['id']] if w else ['', 'none', '']
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows), encoding="utf-8")
    for name, content in tables(read('inventory.tsv')).items():
        (HERE / name).write_text(content, encoding="utf-8")
    print((HERE / 'summary.json').read_text(encoding="utf-8"), flush=True)
    return f, windows, index


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        import node_runtime_measure  # one load of the registry serves both
        node_runtime_measure.write()
    elif sys.argv[1:] == ['--check']:
        import node_runtime_checks
        node_runtime_checks.main()
    else:
        raise SystemExit(__doc__)
