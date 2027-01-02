#!/usr/bin/env python3
"""Owner moves between the lists of action-wire, fees, bridge and transport (node #115) and their neighbours. See README.md.

  owner_moves.py --check    check moves.tsv and holders.tsv against the binary, the type table and the four lists; run the corruption controls
  owner_moves.py --status   how many rows of the registry carry the old owner, the new owner or another one
  owner_moves.py --apply    set component and dependency of every row of moves.tsv in the registry as it is now, whatever body the row has; record the
                            moves in moved-windows.tsv; set the types of holders.tsv in type-owners.tsv; refresh the counts of the four lists in
                            research/progress.json. A second run changes nothing. A row with a third owner stops it before anything is written.
The node is read as data and never run. New code, MIT.
"""
import collections, copy, csv, hashlib, json, os, sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
sys.dont_write_bytecode = True
WORK = ROOT / 'research/work-items'
OWNERS = WORK / 'RE-001-node115-function-owners'
LISTS = {'action-wire': ('RE-010-node115-action-wire-binary-inventory', 'action-wire.tsv'), 'fees': ('RE-004-node115-fees-binary-inventory', 'fees.tsv'),
         'bridge': ('RE-011-i3917-bridge-binary-inventory', 'inventory.tsv'), 'transport': ('RE-012-i3911-transport-binary-inventory', 'transport.tsv')}
# Containers and wrappers: a walk up the callers looks through them.
GENERIC = set('UnvalidatedString UnvalidatedVec UnvalidatedMap UnvalidatedCollection Unvalidated Time User L1Map SideMap UniqueKeyState RawSignatureTracker '
              'HashSignatureTracker SignatureTracker VoteTracker QuorumStatus ValueState'.split())


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def moves():
    return {int(r['start'], 16): r for r in table(HERE / 'moves.tsv')}


_old, _types = {}, []


def before(windows):
    """The same windows in the same order; those that this packet moved carry the owner they had before, all others are unchanged.

    For packets and tests that recompute what was true before the moves. Only a window with the exact new owner of its row is turned back."""
    if not _old:
        _old.update((a, r) for a, r in moves().items() if r['verdict'] == 'move')
    out = []
    for w in windows:
        r = _old.get(w['start']) if w.get('target') == 'node115' else None
        if r and (w['component'], w.get('dependency') or '') == (r['new_owner'], r['new_tag']):
            w = {**w, 'component': r['old_owner'], 'dependency': r['old_tag']}
            if not r['old_tag']:
                del w['dependency']
        out.append(w)
    return out


def types_before(rows):
    """Rows of type-owners.tsv (type first, then owner and basis) as they were before this packet."""
    if not _types:
        _types.append({r['type']: r for r in table(HERE / 'holders.tsv') if r['owner_before'] != r['owner_after']})
    out = []
    for v in rows:
        r = _types[0].get(v[0])
        out.append([v[0], 'component:' + r['owner_before'], r['basis_before'], *v[3:]] if r and v[1] == 'component:' + r['owner_after'] else list(v))
    return out


def counted(name):
    """start -> (end, row) of the functions that the list of a component counts."""
    rows = table(WORK / LISTS[name][0] / LISTS[name][1])
    if name == 'bridge':
        rows = [r for r in rows if r['decision'] == 'bridge' or r['decision'] == 'undecided' and r['owner_on_main'] == 'bridge']
    else:
        rows = [r for r in rows if r['counted'] == 'yes']
    return {int(r['start'], 16): r for r in rows}


def put(path, text):
    """Replace the file, so that a link or a reader never sees half of it."""
    tmp = path.with_name(path.name + '.%d.tmp' % os.getpid())
    tmp.write_text(text)
    tmp.replace(path)


# Binary -----------------------------------------------------------------------------------------------------------------
class Binary:
    """Type names, callers and Locations of every function, from the decoder of the action-wire list."""

    def __init__(self):
        tool = str(WORK / LISTS['action-wire'][0] / 'tool')
        sys.path.insert(0, tool)
        import scan
        sys.path.insert(0, tool)  # scan puts RE-001 first, which has a features.py too
        import features
        self.scan, self.b = scan, features.Binary()
        self.types = {a: {t.split('::')[0] for t in v} for a, v in self.b.types.items() if v}
        self.known = {r['type'] for r in table(OWNERS / 'type-owners.tsv')}

    def up(self, a):
        b = self.b
        return (b.callers[a] | b.taken[a] | b.slot_users.get(a, set())) - {a}

    def names(self, a):
        return self.known.intersection(self.b.names[a])

    def test(self, a):
        """What the function shows itself: type: its derive text; name: one bare type name; under: the types of its nearest type-naming callers."""
        if a in self.types:
            return 'type:' + ','.join(sorted(self.types[a]))
        bare = {t for t in self.names(a) if len(t) > 3}
        if len(bare) == 1:
            return 'name:' + bare.pop()
        seen, queue, hit = {a}, [a], set()
        while queue:
            for c in self.up(queue.pop()) - seen:
                seen.add(c)
                found = self.types[c] - WRAP if c in self.types else {t for t in self.names(c) if len(t) > 3} - WRAP
                if found and (c in self.types or len(found) == 1):
                    hit |= found
                else:
                    queue.append(c)
            if len(seen) > 600:
                return ''
        return 'under:' + ','.join(sorted(hit)) if hit else ''

    def holders(self, t):
        """What the functions name that are met first on every path up from the decoders of t."""
        seen = {a for a, v in self.types.items() if t in v}
        queue, hit = list(seen), collections.Counter()
        while queue:
            x = queue.pop()
            if not self.up(x):
                hit['no caller'] += 1
            for c in self.up(x) - seen:
                seen.add(c)
                found = (self.types[c] if c in self.types else self.names(c)) - GENERIC - {t}
                if found and t not in self.types.get(c, ()):
                    hit['+'.join(sorted(found)) if len(found) < 4 else 'dispatcher naming %d types' % len(found)] += 1
                else:
                    queue.append(c)
        return '; '.join('%s: %d' % x for x in sorted(hit.items()))


WRAP = GENERIC - {'UnvalidatedString', 'Time', 'User'} | {'BucketGuard'}


def problems(rows, binary, types, holders):
    """What the binary or the type table contradicts; empty for the committed files."""
    out = []
    for a, r in rows.items():
        if binary.b.end.get(a) != int(r['end'], 16) or binary.b.size[a] != int(r['bytes']):
            out.append('extent of %#x' % a)
        if binary.test(a) != r['test']:
            out.append('test of %#x: %s' % (a, binary.test(a)))
        kind, _, named = r['test'].partition(':')
        owners = {types.get(t, '') for t in named.split(',')}
        if r['verdict'] == 'move' and kind == 'type' and owners != {r['new_owner']}:
            out.append('%#x names types of %s' % (a, ' '.join(sorted(owners))))
        if not r['evidence'] or not r['source'] or bool(r['reason_not_moved']) == (r['verdict'] == 'move'):
            out.append('no reason for %#x' % a)
    for r in holders:
        if types.get(r['type']) != r['owner_after']:
            out.append('type table: ' + r['type'])
        if binary.holders(r['type']) != r['found_inside']:
            out.append('holders of %s: %s' % (r['type'], binary.holders(r['type'])))
    return out


def lists_agree(rows, lists, now):
    """The four lists against moves.tsv and the registry owners `now` (start -> (component, tag)); empty when no function is counted twice or lost."""
    out, seen = [], {}
    for c, mine in lists.items():
        for a in mine:
            if a in seen:
                out.append('%#x is counted by %s and %s' % (a, seen[a], c))
            seen[a] = c
    for a, r in rows.items():
        if seen.get(a, 'none') != r['counted_by']:
            out.append('%#x is counted by %s, not by %s' % (a, seen.get(a, 'none'), r['counted_by']))
    for a, (c, tag) in now.items():
        if c in lists and not tag and seen.get(a) != c:
            out.append('%#x is registered under %s and counted by %s' % (a, c, seen.get(a, 'none')))
        if a in seen and (c, tag) != (seen[a], '') and a not in rows:
            out.append('%#x is counted by %s and registered under %s' % (a, seen[a], '/'.join(x for x in (c, tag) if x)))
    return out


# Registry ---------------------------------------------------------------------------------------------------------------
def files():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    return ['research/byte-windows.json'] + index['shards']


def windows():
    for path in files():
        for w in json.loads((ROOT / path).read_text()).get('windows', []):
            if w.get('target') == 'node115':
                yield path, w


owner = lambda w: (w['component'], w.get('dependency') or '')  # noqa: E731


def apply():
    rows, edits, log, third, seen = {a: r for a, r in moves().items() if r['verdict'] == 'move'}, collections.defaultdict(dict), [], [], set()
    for path, w in windows():
        r = rows.get(w['start'])
        if r:
            seen.add(w['start'])
            old, new = (r['old_owner'], r['old_tag']), (r['new_owner'], r['new_tag'])
            if w['end'] != int(r['end'], 16) or owner(w) not in (old, new):
                third.append('%#x %s %s' % (w['start'], w['id'], '/'.join(owner(w))))
            elif owner(w) != new:
                edits[path][w['start']] = new
            log.append((w['start'], w['id'], *old, *new))
    if third or seen != set(rows):
        raise SystemExit('nothing written; rows with a third owner or another extent: %s; without a row: %s' % (third, [hex(a) for a in set(rows) - seen]))
    for path, todo in sorted(edits.items()):
        text = (ROOT / path).read_text()
        doc = json.loads(text)
        for w in doc['windows']:
            if w.get('target') == 'node115' and w['start'] in todo:
                w['component'], tag = todo[w['start']]
                w.pop('dependency', None)
                if tag:
                    w['dependency'] = tag
        put(ROOT / path, dump(doc, text))
    pins({path for path, w in windows() if w['start'] in rows})
    moved_windows(log)
    type_table()
    progress()
    print('registry files changed: %d, rows changed: %d' % (len(edits), sum(map(len, edits.values()))))


def pins(changed):
    """The index pins the digest of some of its shards."""
    path = ROOT / 'research/byte-windows.json'
    text = path.read_text()
    doc = json.loads(text)
    stale = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in changed if p in doc['evidence_sha256']}
    stale = {p: v for p, v in stale.items() if doc['evidence_sha256'][p] != v}
    doc['evidence_sha256'].update(stale)
    if stale:
        put(path, dump(doc, text))


def dump(doc, text):
    """The document in the style of its file."""
    if not text.startswith('{\n'):
        return json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n'
    return json.dumps(doc, indent=2, ensure_ascii=False) + '\n'


def moved_windows(log):
    """One row for each moved window, after the rows of its earlier moves; `moved.restore` walks them backwards."""
    path = OWNERS / 'moved-windows.tsv'
    lines = [line + '\t' * (6 - line.count('\t')) for line in path.read_text().splitlines()]  # a row can have lost its empty last fields
    held = {tuple(line.split('\t')[1:6]) for line in lines}
    for a, name, *owners in sorted(log):
        if (name, *owners) not in held:
            lines.append('\t'.join(('%#x' % a, name, *owners, '')))
    put(path, '\n'.join(lines) + '\n')


def type_table():
    path, new = OWNERS / 'type-owners.tsv', {r['type']: r['owner_after'] for r in table(HERE / 'holders.tsv') if r['owner_before'] != r['owner_after']}
    out = []
    for line in path.read_text().splitlines():
        v = line.split('\t')
        if v[0] in new:
            v[1:3] = ['component:' + new[v[0]], 'holder']
        out.append('\t'.join(v))
    put(path, '\n'.join(out) + '\n')
    names = sorted(p.name for p in sorted(OWNERS.iterdir()) if p.is_file() and p.name != 'MANIFEST.sha256')
    put(OWNERS / 'MANIFEST.sha256', ''.join('%s  %s\n' % (hashlib.sha256((OWNERS / n).read_bytes()).hexdigest(), n) for n in names))


def progress():
    """Totals of the four lists, and the compare states of their functions in the registry as it is now."""
    sys.path[:0] = [str(WORK / LISTS['transport'][0]), str(ROOT / 'tools')]
    import decide
    lists = {c: counted(c) for c in LISTS}
    home = {a: c for c, mine in lists.items() for a in mine}
    end = {a: int(r['end'], 16) for mine in lists.values() for a, r in mine.items()}
    comparer, states = decide.Comparer(end, decide.scan.Image()), {c: collections.Counter() for c in LISTS}
    for _, w in windows():
        if w['start'] in home:
            states[home[w['start']]][comparer.state(w)] += 1
    path = ROOT / 'research/progress.json'
    text = path.read_text()
    doc = json.loads(text)
    for c, mine in lists.items():
        doc['components'][c].update(total_function_windows=len(mine), raw_equal_bodies=states[c]['raw-equal'], normalized_only_bodies=states[c]['equal outside fields'])
        print(c, len(mine), dict(states[c]))
    put(path, json.dumps(doc, indent=2, ensure_ascii=False) + '\n')


# Checks -----------------------------------------------------------------------------------------------------------------
def check():
    def need(ok, what):
        print(('ok    ' if ok else 'FAIL  ') + what, flush=True)
        if not ok:
            raise SystemExit(1)
    rows, holders, binary = moves(), table(HERE / 'holders.tsv'), Binary()
    types = {r['type']: r['owner'].replace('component:', '') for r in table(OWNERS / 'type-owners.tsv')}
    now = {w['start']: owner(w) for _, w in windows()}
    lists = {c: counted(c) for c in LISTS}
    moved = [r for r in rows.values() if r['verdict'] == 'move']
    found = problems(rows, binary, types, holders)
    need(not found, 'extents, own type names, callers and holders of %d rows and %d types are as in #115 %s' % (len(rows), len(holders), found[:3] or ''))
    kinds = collections.Counter(r['test'].split(':')[0] or 'none' for r in moved
                                if {types.get(t, '') for t in r['test'].partition(':')[2].split(',')} == {r['new_owner']})
    print('note  %d of %d moves go to the owner of the type that the function names (%d by derive text, %d by bare name) or that its nearest type-naming callers name (%d); '
          'the others rest on the ruling or packet in their row' % (sum(kinds.values()), len(moved), kinds['type'], kinds['name'], kinds['under']))
    left = [hex(a) for a, r in rows.items() if r['verdict'] == 'move' and now.get(a) != (r['new_owner'], r['new_tag'])]
    need(not left, '%d moves are in the registry %s' % (len(moved), left[:5] or ''))
    found = lists_agree(rows, lists, now)
    need(not found, 'no function is in two of the four lists, and each list holds every function registered under its component %s' % (found[:5] or ''))
    strings = binary.b.image.data
    need(strings.count(b'action_delayer.rs') == 0 and strings.count(b'struct ActionDelayer') > 0, '#115 names the type ActionDelayer but no file action_delayer.rs')
    # Corruption controls
    a = next(a for a, r in rows.items() if r['test'] == 'type:SubBuilder')
    broken = copy.copy(binary)
    broken.types = {k: v for k, v in binary.types.items() if k != a}
    need(problems({a: rows[a]}, broken, types, []), 'control: without its derive text %#x fails' % a)
    need(problems({a: rows[a]}, binary, {**types, 'SubBuilder': 'fees'}, []), 'control: with SubBuilder given back to fees %#x fails' % a)
    need(problems({a: {**rows[a], 'end': rows[a]['start']}}, binary, types, []), 'control: a changed extent fails')
    decoder = max(binary.types, key=lambda x: ('UsdcRouting' in binary.types[x], binary.b.size[x]))
    foreign = next(x for x, v in binary.types.items() if v == {'CStaking'})
    broken = copy.copy(binary)
    broken.b = copy.copy(binary.b)
    broken.b.callers = collections.defaultdict(set, {**binary.b.callers, decoder: binary.b.callers[decoder] | {foreign}})
    held = [r for r in holders if r['type'] == 'UsdcRouting']
    need(problems({}, broken, types, held) and not problems({}, binary, types, held), 'control: a CStaking reader that also reads UsdcRouting changes its holders')
    need(lists_agree(rows, {**lists, 'fees': {**lists['fees'], a: {}}}, now), 'control: a moved function that fees still counts is noticed')
    need(lists_agree(rows, lists, {**now, a: ('fees', '')}), 'control: a registry row put back to its old owner is noticed')
    gone = next(iter(lists['transport']))
    need(lists_agree(rows, {**lists, 'transport': {k: v for k, v in lists['transport'].items() if k != gone}}, now), 'control: a function missing from its list is noticed')


def status():
    rows, tally = moves(), collections.Counter()
    for _, w in windows():
        r = rows.get(w['start'])
        if r and r['verdict'] == 'move':
            tally['new' if owner(w) == (r['new_owner'], r['new_tag']) else 'old' if owner(w) == (r['old_owner'], r['old_tag']) else 'third'] += 1
    print(dict(tally))


if __name__ == '__main__':
    {'--check': check, '--apply': apply, '--status': status}.get(sys.argv[1] if len(sys.argv) == 2 else '', lambda: print(__doc__))()
