#!/usr/bin/env python3
"""Function list of component transport of node #115 (issue #3911), decided from the binary.

  decide.py --write     recompute transport.tsv, neighbours.tsv, to_match.tsv, summary.json with the registry as it is now
  decide.py --check     recompute every decision from the binary and the recorded owners (transport.tsv, neighbours.tsv), compare, run
                        the corruption controls; then report (not fail) what the registry changed since
  decide.py --apply     set the transport counts and evidence in research/progress.json from summary.json (used by the landing); refuses when the registry
                        changed a counted function since --write
The binary is read as data and never run. rules.py chooses candidates without opening the registry. New code, MIT.
"""
import collections, csv, hashlib, io, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features, rules, scan  # noqa: E402,E401
ROOT = scan.ROOT
sys.path.insert(0, str(ROOT / 'tools'))
COMPONENT = 'transport'
PACKET = 'research/work-items/RE-012-i3911-transport-binary-inventory'
COLUMNS = ('start end bytes decision counted basis evidence tier rules owner dependency window_id compare').split()
BASES = {
    'location': 'holds a panic Location of net_utils/src and no Location of another first-party crate outside utility files',
    'text': 'names a type or a literal of net_utils that nothing else uses',
    'unit': 'lies in one of the two address runs that hold net_utils code: no function of the run has a Location of another crate than net_utils and base',
    'inside': 'every path up the call graph ends in functions of the three classes above',
    'linked': 'a caller holds an inlined net_utils Location, or the function calls or is reached from functions of the classes above',
    'twin': 'same bytes outside operand fields as a function of the classes above',
    'kept': 'registered to transport; the binary does not show the crate, and nothing disproves transport, so the owner on main stays',
    'doubtful': 'registered to transport, but every use in the binary belongs to another component; counted until the owner is moved',
}
SOLID = ('location', 'text', 'unit', 'inside')
# first and last function of the two runs; check.py proves what BASES says about them
UNITS = ((0x4761d30, 0x4785a10), (0x2ced6b0, 0x2cef6e0))
FILES = (('net_utils/', 'transport'), ('node/src/consensus/', 'consensus'), ('node/', 'node-runtime'), ('l1/src/abci/', 'abci'), ('base/', 'foundation'),
         ('evm_rpc/', 'evm-rpc'), ('info_server/', 'info-api'), ('db/', 'storage'), ('l1/', 'l1'))


def registry():
    """start -> registry row of node #115"""
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    out = {}
    for path in [None] + index['shards']:
        for w in index.get('windows', []) if path is None else json.loads((ROOT / path).read_text())['windows']:
            if w.get('target') == 'node115':
                out[w['start']] = w
    return out


class Comparer:
    """Compare state of one registry row, with the rules of tools/byte_progress.py."""

    def __init__(self, end, image):
        self.end, self.image, self.files, self.json = end, image, {}, {}

    def read(self, path):
        if path not in self.files:
            self.files[path] = (ROOT / path).read_bytes()
        return self.files[path]

    def state(self, w):
        import byte_progress
        a, n = w['start'], w['end'] - w['start']
        if w['end'] != self.end.get(a):
            return 'window is not the whole function'
        s = w['source']
        raw = self.read(s['path'])
        raw = bytes.fromhex(raw.decode()) if s.get('encoding') == 'hex' else raw
        body = raw[s.get('offset', 0):s.get('offset', 0) + s.get('length', n)]
        if hashlib.sha256(body).hexdigest() != s['body_sha256']:
            raise ValueError('source digest of ' + w['id'])
        if len(body) != n or w.get('comparison_mode') == 'extent-mismatch':
            return 'size differs'
        target = self.image.read('.text', a, n)
        if body == target:
            return 'raw-equal'
        ref, rows = w.get('relocations'), []
        if ref:
            if ref['path'] not in self.json:
                self.json[ref['path']] = json.loads(self.read(ref['path']))
            rows = self.json[ref['path']]
            for key in ref['pointer']:
                rows = rows[key]
            rows = [rows] if isinstance(rows, dict) else rows
        r = byte_progress.compare(body, target, rows)
        return 'equal outside fields' if r['relocation_qualified'] else 'differs'


def reviewed():
    with (HERE / 'review.tsv').open() as f:
        return {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}


class Owners(dict):
    """start -> (component, dependency). Remembers which functions a decision asked about; the check has only those."""

    def __init__(self, rows, strict=False):
        super().__init__(rows)
        self.asked, self.strict = set(), strict

    def of(self, a):
        self.asked.add(a)
        if self.strict and a not in self:
            raise KeyError('owner of %#x is not recorded' % a)
        return self.get(a) or ('', '')


class Decider:
    def __init__(self, b, owners, review):
        """owners: start -> (component, dependency) as registered; the only registry input of a decision."""
        self.b, self.owners, self.review = b, owners, review
        self.r = rules.run(b, COMPONENT)
        self.up = lambda a: b.callers[a] | b.taken[a] | b.slot_users.get(a, set())
        self.mine = {a for a, (c, d) in owners.items() if c == COMPONENT and not d}
        self.tagged = {a for a, (c, d) in owners.items() if c == COMPONENT and d}
        added = {a for a, v in review.items() if v['decision'] == COMPONENT}
        self.counted = self.mine | added
        near = set().union(*(self.up(a) | b.callees[a] | b.takes[a] for a in self.counted))
        edge = {a for a in near if not owners.of(a)[0]}  # functions without a window that touch a counted one
        self.listed = set(self.r.why) | self.mine | self.tagged | added | edge | set(review)
        self._bases()

    def net(self, a):
        return sorted({'%s:%d' % x[:2] for x in self.b.locations[a] if x[0].startswith('net_utils/')})

    def _bases(self):
        b, up, why = self.b, self.up, self.r.why
        self.basis = basis = {}
        for a in self.counted:
            v = why.get(a, {})
            if 'location' in v:
                basis[a] = 'location'
            elif ('type' in v or 'name' in v) and 'NodeIp' not in b.types[a]:
                basis[a] = 'text'
            elif any(lo <= a <= hi for lo, hi in UNITS):
                basis[a] = 'unit'
        changed = True
        while changed:  # only counted and library functions in between, and every end is in the classes above
            changed = False
            for a in sorted(self.counted - set(basis)):
                seen, queue, ok = {a}, [a], bool(up(a))
                while queue and ok:
                    for c in up(queue.pop()):
                        if c in basis:
                            continue
                        if not self.owners.of(c)[1] or not up(c) or len(seen) > 40:
                            ok = False
                        elif c not in seen:
                            seen.add(c)
                            queue.append(c)
                if ok:
                    basis[a] = 'inside'
                    changed = True
        solid = set(basis)
        near = lambda a: up(a) | b.callees[a] | b.takes[a]  # noqa: E731
        linked = {a for a in self.counted - solid if any(self.net(c) for c in up(a)) or near(a) & solid}
        for _ in range(2):  # a wrapper around a wrapper, for example the timed decoder around the decoder that takes the runtime lock
            linked |= {a for a in self.counted - solid - linked if up(a) and up(a) <= solid | linked}
        basis.update((a, 'linked') for a in linked)
        kinds = {b.row[a].twin for a in solid | linked if b.size[a] >= 64 and a not in self.review}
        for a in self.counted - solid - linked:
            basis[a] = 'twin' if b.row[a].twin in kinds else 'kept'
        for a in self.counted & set(self.review):
            basis[a] = self.review[a]['basis'] or basis[a]

    def origin(self, a):
        """Own first-party Locations, else the nearest functions up the call graph that hold one."""
        b = self.b
        own = ['%s:%d' % x[:2] for x in b.first_party(a)]
        if own:
            return 'own Locations ' + ' '.join(own[:4])
        seen, level = {a}, {a}
        for depth in range(1, 9):
            level = set().union(*(self.up(x) for x in level)) - seen if level else set()
            seen |= level
            hit = [x for x in sorted(level) if b.first_party(x)]
            if hit:
                return 'no first-party Location; nearest users with one (%d up): ' % depth + ', '.join(
                    '%#x %s:%d' % ((x,) + b.first_party(x)[0][:2]) for x in hit[:3]) + (' and %d more' % (len(hit) - 3) if len(hit) > 3 else '')
            if len(seen) > 3000:
                break
        return 'no first-party Location, and none within 8 calls up' if self.up(a) else 'no first-party Location; nothing in code or data refers to it'

    def evidence(self, a):
        b, basis = self.b, self.basis.get(a)
        v = self.r.why.get(a, {})
        calls = lambda s: ' '.join('%#x' % x for x in sorted(s)[:4]) + (' and %d more' % (len(s) - 4) if len(s) > 4 else '')  # noqa: E731
        if basis == 'location':
            return 'Location ' + ' '.join(self.net(a))
        if basis == 'text':
            return '; '.join('%s %s' % (k, v[k]) for k in ('type', 'name') if k in v)
        if basis == 'inside':
            return 'reached only through net_utils functions: ' + calls(self.up(a))
        if basis == 'unit':
            return 'inside the run %#x..%#x; used by ' % next(u for u in UNITS if u[0] <= a <= u[1]) + calls(self.up(a))
        if basis == 'twin':
            return 'same body as ' + calls({x for x in self.counted if x != a and b.row[x].twin == b.row[a].twin and self.basis[x] != 'twin'})
        text = self.origin(a)
        if basis == 'linked':
            text = 'callers with an inlined net_utils Location: ' + ', '.join('%#x %s' % (c, self.net(c)[0]) for c in sorted(self.up(a)) if self.net(c)) if \
                any(self.net(c) for c in self.up(a)) else 'linked to ' + calls({c for c in self.up(a) | b.callees[a] | b.takes[a] if self.basis.get(c) in BASES})
        return text

    def rows(self):
        b = self.b
        for a in sorted(self.listed):
            c, d = self.owners.of(a)
            note, v = self.review.get(a), self.r.why.get(a, {})
            if a in self.counted:
                decision, basis, text = COMPONENT, self.basis[a], self.evidence(a)
            elif note:
                decision, basis, text = note['decision'], note['basis'], self.origin(a)
            elif d:
                decision, basis, text = 'library:' + d, 'registered', self.origin(a)
            elif c:
                decision, basis, text = 'other:' + c, 'registered', self.origin(a)
            else:
                decision, basis, text = self.by_location(a)
            if note and note['evidence']:
                text = note['evidence'] + ' [' + text + ']'
            yield {'start': '%#x' % a, 'end': '%#x' % b.end[a], 'bytes': b.size[a], 'decision': decision, 'counted': 'yes' if a in self.counted else 'no',
                   'basis': basis, 'evidence': text, 'tier': self.r.tier.get(a, 'none'), 'rules': ' '.join(k for k in rules.RULES if k in v),
                   'owner': c, 'dependency': d}

    def component(self, a):
        """Components named by the Locations of a function, without net_utils and base, which are inlined everywhere."""
        found = [next((n for p, n in FILES if x[0].startswith(p)), 'l1') for x in self.b.first_party(a)]
        return collections.Counter(x for x in found if x not in (COMPONENT, 'foundation'))

    def by_location(self, a):
        """Unregistered: the component of its own Locations; base if it has only those; else the component all nearest users name."""
        own = self.component(a)
        if own:
            return 'other:' + own.most_common(1)[0][0], 'location', self.origin(a)
        if self.b.first_party(a):
            return 'other:foundation', 'location', self.origin(a)
        seen, level = {a}, {a}
        for depth in range(1, 8):
            level = set().union(*(self.up(x) for x in level)) - seen if level else set()
            seen |= level
            names = sorted({self.component(x).most_common(1)[0][0] for x in level if self.component(x)})
            if names:
                user = next(x for x in sorted(level) if self.component(x))
                text = 'no Location; users %d calls up, such as %#x, name %s' % (depth, user, ' and '.join(names))
                return ('other:' + names[0], 'users', text) if len(names) == 1 else ('undecided', '', text)
        return 'undecided', '', self.origin(a)


def table(rows):
    out = io.StringIO()
    w = csv.DictWriter(out, COLUMNS, delimiter='\t', lineterminator='\n', quoting=csv.QUOTE_NONE, quotechar=None)
    w.writeheader()
    w.writerows(rows)
    return out.getvalue()


def load_table():
    with (HERE / 'transport.tsv').open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def to_match(rows):
    todo = [r for r in rows if r['counted'] == 'yes' and r['compare'] != 'raw-equal']
    todo.sort(key=lambda r: (-int(r['bytes']), r['start']))
    return 'start\tend\tbytes\tcompare\towner\tbasis\n' + ''.join('\t'.join((r['start'], r['end'], str(r['bytes']), r['compare'],
        '/'.join(x for x in (r['owner'], r['dependency']) if x) or '-', r['basis'])) + '\n' for r in todo)


def summary(rows, callees):
    tally = lambda key, s: dict(sorted(collections.Counter(r[key] for r in s).items()))  # noqa: E731
    count = [r for r in rows if r['counted'] == 'yes']
    size = lambda s: sum(int(r['bytes']) for r in s)  # noqa: E731
    library = [r for r in rows if r['owner'] == COMPONENT and r['dependency'] and r['counted'] == 'no']
    return {'target_sha256': scan.SHA, 'component': COMPONENT, 'issue': 3911,
            'total_function_windows': len(count), 'bytes': size(count),
            'raw_equal_bodies': sum(r['compare'] == 'raw-equal' for r in count),
            'normalized_only_bodies': sum(r['compare'] == 'equal outside fields' for r in count),
            'compare': tally('compare', count), 'basis': tally('basis', count),
            'bytes_by_basis': {k: size([r for r in count if r['basis'] == k]) for k in BASES},
            'counted_but_not_registered_first_party_here': [r['start'] for r in count if r['owner'] != COMPONENT or r['dependency']],
            'doubtful': [r['start'] for r in count if r['basis'] == 'doubtful'],
            'called_or_referenced_without_a_window': callees,
            'listed': len(rows), 'decisions': tally('decision', rows), 'undecided': [r['start'] for r in rows if r['decision'] == 'undecided'],
            'library_rows_registered_to_transport': {'functions': len(library), 'bytes': size(library), 'compare': tally('compare', library)}}


def dump(value):
    return json.dumps(value, indent=1) + '\n'


def owners_of(reg):
    return Owners({a: (w['component'], w.get('dependency') or '') for a, w in reg.items()})


def full(b, reg, review):
    comparer, rows, owners = Comparer(b.end, b.image), [], owners_of(reg)
    for r in Decider(b, owners, review).rows():
        w = reg.get(int(r['start'], 16))
        rows.append({**r, 'window_id': w['id'] if w else '', 'compare': comparer.state(w) if w else 'no window'})
    listed = {int(r['start'], 16) for r in rows}
    seen = ''.join('%#x\t%s\t%s\n' % (a, *owners.of(a)) for a in sorted(owners.asked - listed))
    return rows, 'start\towner\tdependency\n' + seen


def recorded(rows):
    """The owners a decision may use in a check: those of the table and of its neighbours. '' means no window."""
    out = {int(r['start'], 16): (r['owner'], r['dependency']) for r in rows}
    for line in (HERE / 'neighbours.tsv').read_text().split('\n')[1:-1]:
        a, c, d = line.split('\t')
        out[int(a, 16)] = (c, d)
    return out


def open_callees(b, rows):
    """Functions that a counted function calls or points to and that have no window (point 4 of the identity bar)."""
    bare = {int(r['start'], 16) for r in rows if not r['owner']}
    return {'%#x' % x: ' '.join(sorted({r['start'] for r in rows if r['counted'] == 'yes' and x in b.callees[int(r['start'], 16)] | b.takes[int(r['start'], 16)]}))
            for x in sorted(bare) if any(r['counted'] == 'yes' and x in b.callees[int(r['start'], 16)] | b.takes[int(r['start'], 16)] for r in rows)}


def apply():
    rows, now = [r for r in load_table() if r['counted'] == 'yes'], registry()
    comparer = Comparer({int(r['start'], 16): int(r['end'], 16) for r in rows}, scan.Image())
    for r in rows:
        w = now.get(int(r['start'], 16))
        if (comparer.state(w) if w else 'no window') != r['compare'] or (w and [w['component'], w.get('dependency') or ''] != [r['owner'], r['dependency']]):
            raise SystemExit(r['start'] + ' changed in the registry since the table was written: run --write again')
    late = [a for a, w in now.items() if w['component'] == COMPONENT and not w.get('dependency') and '%#x' % a not in {r['start'] for r in rows}]
    if late:
        raise SystemExit('new transport windows: ' + ' '.join(map(hex, late)))
    path = ROOT / 'research/progress.json'
    text = path.read_text()
    doc = json.loads(text)
    row, s = doc['components'][COMPONENT], json.loads((HERE / 'summary.json').read_text())
    for key in ('total_function_windows', 'raw_equal_bodies', 'normalized_only_bodies'):
        row[key] = s[key]
    for item in (PACKET + '/README.md', PACKET + '/transport.tsv', 'tests/test_transport_binary_inventory_115.py'):
        if item not in row['evidence']:
            row['evidence'].append(item)
    new = json.dumps(doc, indent=2, ensure_ascii='\\u' in text) + '\n'
    if json.dumps(json.loads(text), indent=2, ensure_ascii='\\u' in text) + '\n' != text:
        raise SystemExit('research/progress.json has another format; not touched')
    path.write_text(new)
    print('progress.json: transport', s['total_function_windows'], s['raw_equal_bodies'], s['normalized_only_bodies'])


OLD = ROOT / 'research/work-items/RE-012-node115-transport-function-inventory'
OLD_TEST = ROOT / 'tests/test_transport_function_inventory_115.py'
NOTE = """
> Superseded on 2026-12-25 for the function total: `research/progress.json` now takes it from
> [RE-012-i3911-transport-binary-inventory](../RE-012-i3911-transport-binary-inventory/README.md), which decides the list
> from the binary. The owner reviews below stay valid. Do not write the total of this packet to progress.json again.
"""
WAS = """        total = len(rows('inventory.tsv'))
        self.assertEqual(row['total_function_windows'], total)
"""
NOW = """        # superseded: the total comes from the list that is decided from the binary
        total = json.loads((ROOT / 'research/work-items/RE-012-i3911-transport-binary-inventory/summary.json').read_text())['total_function_windows']
        self.assertEqual(row['total_function_windows'], total)
"""


def supersede():
    """Point the older registry-derived packet and its test at this list. Does nothing the second time."""
    readme = OLD / 'README.md'
    text = readme.read_text()
    if 'Superseded on 2026-12-25' not in text:
        head, rest = text.split('\n', 1)
        old = hashlib.sha256(text.encode()).hexdigest()
        text = head + '\n' + NOTE + rest
        manifest = (OLD / 'MANIFEST.sha256').read_text()
        if manifest.count(old + '  README.md') != 1:
            raise SystemExit('the manifest of the older packet does not name its README')
        readme.write_text(text)
        (OLD / 'MANIFEST.sha256').write_text(manifest.replace(old, hashlib.sha256(text.encode()).hexdigest()))
    test = OLD_TEST.read_text()
    if NOW not in test:
        if test.count(WAS) != 1:
            raise SystemExit('the older test has changed; not touched')
        OLD_TEST.write_text(test.replace(WAS, NOW))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else '--help'
    if mode == '--apply':
        apply()
        return supersede()
    if mode not in ('--write', '--check'):
        return print(__doc__)
    b, review = features.Binary(), reviewed()
    if mode == '--write':
        rows, neighbours = full(b, registry(), review)
        rows = [{k: str(v) for k, v in r.items()} for r in rows]
        result = dump(summary(rows, open_callees(b, rows)))
        (HERE / 'transport.tsv').write_text(table(rows))
        (HERE / 'to_match.tsv').write_text(to_match(rows))
        (HERE / 'neighbours.tsv').write_text(neighbours)
        (HERE / 'summary.json').write_text(result)
        return print(result)
    import check
    check.run(b, review)


if __name__ == '__main__':
    main()
