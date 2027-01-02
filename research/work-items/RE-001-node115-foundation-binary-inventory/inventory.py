#!/usr/bin/env python3
"""Function list of component foundation (issue #3906) of node #115, decided from the binary. See README.md.

  inventory.py --write   decide every candidate with the registry of this checkout; writes inventory.tsv, open.tsv, moves.tsv, summary.json
  inventory.py --check   decide again from the binary, decisions.tsv and the owners recorded in inventory.tsv; compare; controls
  inventory.py --live    print what the registry changed since --write (never fails)
The node is read as data and never run. A registered owner is used for three things only: a function registered under foundation without a
dependency tag that no rule finds keeps its owner (layer `main`, counted apart); a function that no rule ties to foundation keeps the owner
it has; a dependency tag inside BLOCK means library. The label is used for one thing: to know drop glue and the readers of layer `main`.
"""
import collections, csv, fnmatch, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features  # noqa: E402
import spec  # noqa: E402

ME = spec.ME
COLUMNS = 'start end bytes decision layer rule evidence owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:7]
NUMBER = re.compile(r'0x[0-9a-f]+|\b\d+\b')
DROP = re.compile(r'drop[-_ ](?:in_place|w\d)|[Dd]rop glue|, drop |\bdrop (?:Result|of|<)|l1map-drop|\bDrop(?: of|>| glue)|as Drop|-drop-|bulk-drop|dual-drop')
READER = re.compile(r'reader|Deserialize|visit|decode|Visitor|expecting|Serialize|serializ|encoder')
CONTAINER = re.compile(r'L1Map|l1_map|SmallMap|small_map|SeqMap|IndexMap|DequeMap|from_unique_rows|pair map|map_rows|Pairs|rows|[Ll]iner|[Rr]olling|line writer|^base ')
GENERIC = re.compile(r'L1Map|l1_map|SeqMap|SmallMap|small_map')
SAME = re.compile(r'(?:same compiled body as|exact copy of|same-destination duplicate of|[Ss]ame body as) ([\w\-]+)')


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(' '.join(str(x).split()) for x in r) + '\n' for r in rows)


def hexes(s, n=4):
    return ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')


def patterns():
    c = json.loads((ROOT / 'research/components.json').read_text(encoding="utf-8"))
    return [(p, x['id']) for x in (c if isinstance(c, list) else c['components']) for p in x['patterns']]


class Decider:
    def __init__(self, b, owners, hand=None, known=None):
        """owners: start -> (component or component/dependency, label) for registered functions; known: the functions of a table written before"""
        self.b, self.owners, self.known, self.skipped = b, owners, known, set()
        self.hand = {int(r['start'], 16): r for r in (read('decisions.tsv') if hand is None else hand)}
        self.table_owner = {}
        with (ROOT / 'research/work-items/RE-001-node115-function-owners/type-owners.tsv').open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                self.table_owner[r['type']] = (r['owner'].removeprefix('component:'), r['basis'])
        self.patterns, self.files = patterns(), {}
        self.derive = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        # A visitor's `expecting` text names the type; the vtable that holds it is used by the function that reads the type.
        self.visits = collections.defaultdict(set)
        for a, t in self.derive.items():
            if t and b.size[a] < 64:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.visits[u] |= t
        self.index = {a: i for i, a in enumerate(b.starts)}

    def up(self, a):
        return self.b.callers[a] | self.b.taken[a] | self.b.slot_users.get(a, set())

    def near(self, a):
        i = self.index[a]
        return [self.b.starts[j] for j in (i - 1, i + 1) if 0 <= j < len(self.b.starts)]

    def owner_of_file(self, f):
        if f not in self.files:
            short = f.replace('/src/', '/', 1)
            self.files[f] = max(((len(p), c) for p, c in self.patterns if fnmatch.fnmatch(short, p)), default=(0, 'nobody'))[1]
        return self.files[f]

    def base_only(self, a):
        """First-party Locations of the function when all of them name base/src files, else ()."""
        own = [x for x in self.b.first_party(a) if not re.match(spec.UTILITY, x[0]) or x[0].startswith(spec.FILES)]
        return own if own and all(x[0].startswith(spec.FILES) for x in own) else ()

    def visitor(self, a):
        return any('duplicate key' in t for t in self.b.texts[a]) or 'duplicat' in self.b.names[a]

    def of_type(self, t):
        """(decision, reason) for one type name"""
        if t in spec.TYPES:
            return ME, spec.TYPES[t]
        if t in spec.ALIEN:
            o, why = spec.ALIEN[t]
            return (o if o == 'undecided' else 'other:' + o), why
        o, basis = self.table_owner.get(t, ('', 'not in the type table'))
        if o.startswith('crate:') or o.startswith('sysroot'):
            return 'library', basis
        return ('other:' + o if o else 'undecided'), basis

    def by_types(self, names):
        got = {t: self.of_type(t) for t in sorted(names)}
        kinds = {v[0] for v in got.values()}
        return kinds.pop() if len(kinds) == 1 else ME if kinds and kinds <= {ME, 'undecided'} and ME in kinds else 'undecided', '; '.join('%s: %s' % (t, v[1]) for t, v in got.items())

    def reach(self, a):
        """Types and foreign first-party files met first on every way up from a; None when the walk grows past 300 functions."""
        b, seen, queue, hit = self.b, {a}, [a], set()
        while queue:
            x = queue.pop()
            for c in self.up(x) - seen - {x}:
                seen.add(c)
                t = (self.derive[c] if b.size[c] > 64 else None) or self.visits.get(c)
                other = {x[0] for x in b.first_party(c) if not x[0].startswith('base/')}
                if t:
                    hit |= t
                elif other:
                    hit |= {'@' + f for f in other}
                else:
                    queue.append(c)
            if len(seen) > 300:
                return None
        return hit

    def test(self, a, check):
        """One condition of decisions.tsv, tested in the binary."""
        b, (kind, _, v) = self.b, check.partition(':')
        if kind == 'callers':
            return self.up(a) == {int(x, 16) for x in v.split(',')}
        if kind == 'called-by':
            return int(v, 16) in self.up(a)
        if kind == 'calls':
            return int(v, 16) in b.callees[a]
        if kind == 'next-to':
            return int(v, 16) in self.near(a)
        if kind == 'location':
            return any(v in x[0] for x in b.locations[a])
        if kind == 'name':
            return v in b.names[a]
        if kind == 'no-first-party-location':
            return not b.first_party(a)
        if kind == 'base-locations-only':
            return bool(self.base_only(a))
        if kind == 'in-block':
            return self.inside(a)
        raise ValueError(check)

    @staticmethod
    def inside(a):
        return spec.BLOCK[0] <= a < spec.BLOCK[1]

    def shape(self, a):
        """Digest of the instructions with every number left out, or None under 20 instructions."""
        lines = ['%s %s' % x[2:] for x in features.scan_lines(self.b.image, a, self.b.end[a])]
        return hashlib.blake2b(NUMBER.sub('#', '\n'.join(lines)).encode(), digest_size=8).digest() if len(lines) >= 20 else None

    def first(self, a):
        """Decision without the layers `twin` and `main`: (decision, layer, rule, evidence) or None."""
        b, o = self.b, self.owners.get(a, ('', ''))[0]
        if a in self.hand:
            r = self.hand[a]
            failed = [c for c in r['checks'].split() if not self.test(a, c)]
            if failed:
                raise SystemExit('%#x fails %s' % (a, ' '.join(failed)))
            return r['decision'], 'binary' if r['decision'] == ME else '', 'by-hand', r['reason'] + (' [tested: %s]' % r['checks'] if r['checks'] else ' [not tested]')
        lib = '/' in o
        own = self.base_only(a)
        where = ' '.join(dict.fromkeys('%s:%d' % x[:2] for x in own))
        if self.derive[a]:
            d, why = self.by_types(self.derive[a])
            if lib and d == ME:
                return 'library', '', 'derive-text', 'dependency row that names %s; a generic of a library over the type' % ' '.join(sorted(self.derive[a]))
            return d, 'binary' if d == ME else '', 'derive-text', 'derive text names ' + why
        if self.inside(a):
            if own:
                return ME, 'binary', 'base-location', where + ', in the base part of .text'
            if o == ME:
                return ME, 'binary', 'base-block', 'in the base part of .text and not library code on main; reached from ' + (hexes(self.up(a)) or 'no direct reference')
            if lib:
                return 'library', '', 'base-block', 'dependency row in the base part of .text; no first-party Location'
            if o:
                return 'other:' + o, '', 'base-block', 'no Location; code of the base crate, filed under its only use. The placement alone would say foundation'
        if self.visitor(a) and not b.first_party(a):
            return ME, 'binary', 'map-visitor', 'raises `duplicate key`, the text of the ordered-map visitors of base; reached from ' + hexes(self.up(a))
        if o and own and o == ME:
            return ME, 'binary', 'base-location', where
        if own and lib and b.size[a] > 64:
            return ME, 'binary', 'base-location', where + ': library generic with a base closure inlined; no other first-party Location'
        bare = {t for t in b.names[a] if t in spec.TYPES or t in spec.ALIEN or t in self.table_owner}
        if bare and b.size[a] <= 64 and not lib:
            d, why = self.by_types(bare)
            return d, 'binary' if d == ME else '', 'type-name', 'passes the type name ' + why
        if own and o:
            return 'other:' + o, '', 'travelling-location', where + ': a #[track_caller] or inlined line of base; the function around it is filed under ' + o
        if o and o != ME and not lib and GENERIC.search(self.owners[a][1]):
            return None
        if o and o != ME:
            return ('library' if lib else 'other:' + o), '', 'owner-on-main', 'nothing in the function names base'
        other = sorted({x[0] for x in b.first_party(a) if not re.match(spec.UTILITY, x[0])})
        if other:
            who = {self.owner_of_file(f) for f in other}
            return ('other:' + who.pop() if len(who) == 1 else 'undecided'), '', 'location', 'Locations ' + ' '.join(other) + ('' if len(who) < 1 else ' of several components; its own file decides it')
        return None

    def decide(self, starts):
        """start -> decision for a list of starts"""
        out = {a: self.first(a) for a in starts}
        proved = {}
        for a, d in out.items():
            if d and d[1] == 'binary' and d[2] in ('base-location', 'map-visitor', 'base-block', 'by-hand') and (s := self.shape(a)):
                proved.setdefault(s, a)
        for a in starts:
            if out[a]:
                continue
            o, label = self.owners.get(a, ('', ''))
            up = 'reached from ' + (hexes(self.up(a)) or 'no direct reference')
            if o and o != ME:
                twin = proved.get(self.shape(a))
                if twin is None or DROP.search(label):
                    out[a] = 'other:' + o, '', 'map-generic-elsewhere', 'the label on main names an ordered map of base, the function itself does not; ' + up
                else:
                    out[a] = 'undecided', '', 'map-generic-elsewhere', 'filed under %s; same instructions with other numbers as %#x (%s) and the label on main names an ordered map of base. ' \
                        'Whether instances of the map generics follow the map or the row type decides it; %s' % (o, twin, out[twin][2], up)
                continue
            if o != ME:
                lib = [x[0] for x in self.b.locations[a]]
                if lib and not self.b.first_party(a):
                    out[a] = 'library', '', 'library-location', 'no window; its Locations are all in library code (%s); %s' % (lib[0].split('z_vendor/')[-1].split('/library/')[-1], up)
                else:
                    out[a] = 'undecided', '', 'no-window', 'no window and no name; the type of its caller decides it; ' + up
                continue
            if DROP.search(label):
                out[a] = 'library', 'held', 'drop-glue', 'drop glue: filed under core by RE-001-node115-function-owners; ' + up
                continue
            twin = proved.get(self.shape(a))
            if twin is not None:
                out[a] = ME, 'twin', 'same-instructions', 'same instructions with other numbers as %#x (%s); %s' % (twin, out[twin][2], up)
                continue
            if READER.search(label) and not CONTAINER.search(label):
                hit = self.reach(a)
                if hit and not any(h.startswith('@') for h in hit):
                    d, why = self.by_types(hit)
                    if d != 'undecided':
                        out[a] = d, 'binary' if d == ME else '', 'reached-type', 'field reader or writer; every way up meets first ' + why
                        continue
                out[a] = 'undecided', '', 'reached-type', 'field reader or writer without a type name; its type decides it; the ways up meet ' + (' '.join(sorted(hit)[:6]) if hit else 'too many functions')
                continue
            out[a] = ME, 'main', 'owner-on-main', 'registered under foundation; no rule finds it; ' + up
        return out

    def table(self):
        b, starts = self.b, set(self.hand)
        starts |= {a for a, (o, _) in self.owners.items() if o == ME} | {a for a in b.starts if self.inside(a)}
        starts |= {a for a in b.starts if self.derive[a] & (set(spec.TYPES) | set(spec.ALIEN)) or self.visitor(a) and not b.first_party(a) or self.base_only(a)}
        starts |= {a for a, (o, label) in self.owners.items() if '/' not in o and GENERIC.search(label)}
        out = self.decide(sorted(starts))
        # Functions without a window next to the owned ones: callers, callees and direct neighbours in the address order
        mine = {a for a, d in out.items() if d[0] == ME}
        more = {c for a in mine for c in self.up(a) | b.callees[a] | b.takes[a] | set(self.near(a)) if c not in self.owners and c not in out}
        if self.known is not None:
            self.skipped = more - self.known
            more &= self.known
        out |= self.decide(sorted(more))
        return [['%#x' % a, '%#x' % b.end[a], str(b.size[a]), *(' '.join(x.split()) for x in out[a])] for a in sorted(out)]


def registry():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    components = json.loads((ROOT / 'research/components.json').read_text(encoding="utf-8"))['components']
    # Only code windows are read here, so the registry of data windows and its evidence files stay out of it.
    load, data = byte_progress.load_registry, 'research/data-windows.json'
    byte_progress.load_registry = lambda root, path: {'evidence_sha256': {}, 'targets': {}} if str(path) == data else load(root, path)
    out, labels = {}, {}
    rows = [w for w in byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)['windows'] if w.get('target') == 'node115']
    for w in rows:
        labels[w['id']] = w.get('label') or ''
    for w in rows:
        state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'unmatched'
        label = labels[w['id']]
        for _ in range(6):  # a label that only names another window is replaced by the label of that window
            m = SAME.match(label)
            if not m or m[1] not in labels:
                break
            label = labels[m[1]]
        out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', label)[:200], state, w['end'])
    return out


def counted(r):
    return r['decision'] == ME


def size(rows):
    rows = list(rows)
    return {'functions': len(rows), 'bytes': sum(int(r['bytes']) for r in rows)}


def group(rows, key):
    return {k: size(r for r in rows if r[key] == k) for k in sorted({r[key] for r in rows})}


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'] == ME]
    return {'target_sha256': features.scan.SHA, 'component': ME, 'issue': 3906, 'candidates': len(rows), 'owned': size(count), 'owned_by_layer': group(count, 'layer'),
            'owned_by_rule': group(count, 'rule'), 'owned_by_compare_state': group(count, 'compare_state'),
            'owned_registered_foundation': size(r for r in count if r['owner_on_main'] == ME),
            'owned_registered_with_a_dependency_tag': size(r for r in count if '/' in r['owner_on_main']),
            'owned_registered_elsewhere': group([r for r in count if r['owner_on_main'] not in ('', ME) and '/' not in r['owner_on_main']], 'owner_on_main'),
            'registered_foundation_without_a_tag': size(mine), 'registered_foundation_by_decision': group(mine, 'decision'),
            'drop_glue_held_out': size(r for r in rows if r['rule'] == 'drop-glue'),
            'without_window': {k: size(r for r in rows if not r['owner_on_main'] and r['decision'].split(':')[0] == k) for k in (ME, 'other', 'library', 'undecided')}}


def good(r):
    return r['compare_state'] in ('raw-equal', 'relocation-qualified')


def still_open(rows):
    left = sorted((r for r in rows if counted(r) and not good(r)), key=lambda r: (-int(r['bytes']), int(r['start'], 16)))
    return text(['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'evidence'], [[r[k] for k in ('start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'evidence')] for r in left])


def moves(rows):
    """Proposed owner changes. No window is moved by this packet."""
    out = []
    for r in rows:
        o = r['owner_on_main']
        if o and counted(r) and o != ME or o == ME and r['decision'].startswith('other:'):
            out.append([r['start'], r['bytes'], o, r['decision'].removeprefix('other:'), r['rule'], r['evidence']])
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'rule', 'evidence'], out)


def write():
    reg = registry()
    b = features.Binary()
    rows = []
    for r in Decider(b, {a: v[:2] for a, v in reg.items()}).table():
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[3] in (None, int(r[1], 16)) or o[2] == 'unmatched', 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows), encoding="utf-8")
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows), encoding="utf-8")
    (HERE / 'moves.tsv').write_text(moves(rows), encoding="utf-8")
    (HERE / 'summary.json').write_text(json.dumps(summarize(rows), indent=1) + '\n', encoding="utf-8")
    print(json.dumps(summarize(rows), indent=1))


def live():
    now, rows = registry(), read('inventory.tsv')
    for r in rows:
        o = now.get(int(r['start'], 16), ('', '', 'none'))
        if (o[0], o[2]) != (r['owner_on_main'], r['compare_state']):
            print(r['start'], r['bytes'], r['decision'], '|', r['owner_on_main'] or 'no window', r['compare_state'], '->', o[0] or 'no window', o[2])
    known = {int(r['start'], 16) for r in rows}
    print('registered under foundation without a tag, not in the table:', *('%#x' % a for a, v in now.items() if v[0] == ME and a not in known))


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    elif sys.argv[1:] in (['--write'], ['--live']):
        {'--write': write, '--live': live}[sys.argv[1]]()
    else:
        raise SystemExit(__doc__)
