#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to assets. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, moves.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The binary is read as data and never run. The registry gives the owner on main, the compare state and the label; the owner and the dependency tag are used only
to name the other owner of a function, the label only to know drop glue. No function is owned because main says so. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features, spec  # noqa: E402,E401

ME = spec.ME
TYPES = set(spec.TYPES)
FIRST_PARTY_NEUTRAL = re.compile(r'(?:base|global_constants)/')
# Files whose code is inlined into many modules: their Locations never anchor a module (facts.py of RE-001-node115-open-lead-rulings).
SHARED = re.compile(r'(?:base|net_utils|global_constants)/|l1/src/(?:(?:qtys|asset|dex_registry)/|clearinghouse/oracle/oracle\.rs|'
                    r'(?:wire_qty|spot_meta|perp_meta|books|simulate_panic|raw_vlm|scaled_vlm|agent_tracker|nonce_set)\.rs)')
MODULE = {'exchange': 'exchange', 'clearinghouse': 'risk', 'spot_clearinghouse': 'risk', 'book': 'orderbook', 'bole': 'l1-shared', 'abci': 'abci', 'vault': 'vaults', 'action': 'action-wire',
          'c_staking': 'staking', 'staking': 'staking', 'evm': 'evm', 'fee_tracker': 'fees'}
DROP = re.compile(r'drop_in_place|drop glue|\bDrop of\b|as Drop')
LIMIT, NEAR = 600, 300
COLUMNS = 'start end bytes decision rule evidence paths users locations owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:9]


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def hexes(s, n=4):
    return ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['needs'], r['reason'])
    return out


def rulings():
    """start -> row of RE-001-node115-open-lead-rulings, for the functions of its assets table"""
    with (ROOT / 'research/work-items/RE-001-node115-open-lead-rulings/rulings.tsv').open() as f:
        return {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if r['table'] == ME}


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label)"""
        self.b, self.owners, self.hand, self.ruled = b, owners, hand(), rulings()
        self.index = {a: i for i, a in enumerate(b.starts)}
        self.type_of = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        self.locs = {a: b.first_party(a) for a in b.starts}
        self.table = {}
        with (ROOT / 'research/work-items/RE-001-node115-function-owners/type-owners.tsv').open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                self.table[r['type']] = r['owner'].removeprefix('component:')
        self.holders = collections.Counter((x[0], x[1]) for a in b.starts for x in set((y[0], y[1]) for y in self.locs[a]))
        self.anchor = {}
        for a, locs in self.locs.items():
            m = {self.module(x[0]) for x in locs if not SHARED.match(x[0])}
            if len(m) == 1:
                self.anchor[a] = m.pop()
        self._private()
        # A function that passes &dyn Expected holds the vtable whose fourth entry is the expecting function of a visitor.
        self.expects = collections.defaultdict(set)
        for a in b.starts:
            t = self.type_of[a] | self.priv.get(a, set())
            if t and b.size[a] < 200:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.expects[u] |= t
        self.kind, self.byte_names, self.up_cache = {}, {}, {}
        self.core = {a for a in b.starts if self.own(a)}
        strong = {a for a in self.core if self.own(a)[0] in ('method-line', 'run', 'run-place', 'shared-method', 'field-names')}
        self.twins = collections.defaultdict(list)
        self.same = collections.defaultdict(list)
        for r in b.rows:
            self.same[r.twin].append(r.start)
        for a in sorted(strong):
            if b.size[a] >= 130 and len(self.same[b.row[a].twin]) <= 6:
                self.twins[b.row[a].twin].append(a)

    @staticmethod
    def module(path):
        m = re.match(r'l1/src/([a-z0-9_]+)', path)
        return 'l1::' + m[1] if m else path.split('/')[0]

    def _private(self):
        """Functions that point to a format string which names a private quantity type (`u64<suffix> for NtlPriv`)."""
        self.priv = {}
        im = self.b.image
        for r in self.b.rows:
            if r.end - r.start > 200:
                continue
            for _, kind, to, _ in r.refs:
                if kind == 'lea' and im.inside('.rodata', to, 64):
                    t = im.read('.rodata', to, 64)
                    got = {p for p in spec.PRIV if (b' for ' + p.encode()) in t[:64].split(b'\0')[0]}
                    if got:
                        self.priv[r.start] = self.priv.get(r.start, set()) | got

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def mine(self, a):
        """Locations in files of assets, and the other first-party files outside base."""
        own = sorted({(x[0], x[1]) for x in self.locs[a] if x[0].startswith(spec.FILES)})
        return own, sorted({x[0] for x in self.locs[a] if not x[0].startswith(spec.FILES) and not FIRST_PARTY_NEUTRAL.match(x[0])})

    def run_of(self, a):
        return next((r for r in spec.RUNS if r[0] <= a <= r[1]), None)

    def heads(self, a):
        """The texts at the .rodata addresses that the function refers to; the address does not show where a text ends."""
        if a not in self.byte_names:
            im, out = self.b.image, set()
            for _, _, to, _ in self.b.row[a].refs:
                if to is not None and im.inside('.rodata', to, 48):
                    t = im.read('.rodata', to, 48)
                    if t[:1].isalnum():
                        out.add(t.decode('latin1'))
            self.byte_names[a] = out
        return self.byte_names[a]

    def holds(self, a, key):
        names = self.b.names[a]
        if key in names:
            return True
        # Comparisons load a long name in pieces of 16, 8 and 4 bytes: its first piece and one that ends it.
        if len(key) > 4 and key[:8 if len(key) >= 8 else 4] in names and any(len(n) >= 3 and key.endswith(n) for n in names):
            return True
        return len(key) >= 6 and any(t.startswith(key[:16]) for t in self.heads(a))

    def own(self, a):
        """(rule, evidence) when the function itself shows assets, else None. No registry."""
        if a not in self.kind:
            self.kind[a] = self._own(a)
        return self.kind[a]

    def _own(self, a):
        b, types, names = self.b, self.type_of[a], set(self.b.names[a])
        if types:
            return ('derive-text', 'derive text names ' + ' '.join('%s (%s)' % (t, spec.TYPES[t].split(';')[0]) for t in sorted(types))) if types <= TYPES else None
        if a in self.priv:
            return 'private-quantity', 'formats a text about ' + ' '.join(sorted(self.priv[a])) + ', a private type of the quantities'
        own, other = self.mine(a)
        if other:
            return None
        if any(x in spec.OWN_LINE and self.holders[x] == 1 for x in own):
            return 'method-line', 'the only function with ' + ' '.join('%s:%d' % x for x in own if x in spec.OWN_LINE)
        if b.size[a] <= 64 and names and names <= TYPES:
            return 'type-name', 'newtype code that passes the type name ' + ' '.join(sorted(names))
        # Two short type names; the second is the marker Perp, Spot or the like. Cut pieces of one letter are left out.
        full = {n for n in names if len(n) > 1}
        if 120 <= b.size[a] <= 330 and full and full <= spec.QUANTITY:
            return 'quantity-text', 'writes the debug text of ' + ' '.join(sorted(full))
        expected = self.expects.get(a, set())
        if b.size[a] > 170 and expected and (expected <= set(spec.PRIV) or expected <= TYPES and '/' not in self.owners.get(a, ('',))[0]):
            return 'expecting', 'visitor or reader with the expecting text of ' + ' '.join(sorted(expected))
        if 100 < b.size[a] <= 1300 and not any(len(n) >= 8 and n[0].isupper() and self.table.get(n) and n not in TYPES for n in names):
            for t, keys in spec.KEYS:
                if all(self.holds(a, k) for k in keys):
                    return 'field-names', 'uses the field names of %s: %s' % (t, ' '.join(keys))
        if (r := self.run_of(a)) and own:
            return 'run', 'stands in the run %#x..%#x (%s) with Locations only of %s' % (*r, ' '.join('%s:%d' % x for x in own))
        tag = '/' in self.owners.get(a, ('',))[0] or DROP.search(self.owners.get(a, ('', ''))[1] or '')
        if r and not tag and not self.library_only(a) and not names & spec.OTHER_ENUMS and b.size[a] > 100:
            return 'run-place', 'names nothing, stands in the run %#x..%#x (%s)' % r
        if own and b.size[a] <= 1500:
            m = {self.anchor[u] for u in self.users(a) if u in self.anchor}
            if len(m) >= 3 and not self.bracket(a):
                return 'shared-method', 'Locations only of %s, and called from the modules %s: a method of the types of these files' % (' '.join('%s:%d' % x for x in own), ' '.join(sorted(m)))
        return None

    def bracket(self, a):
        """The module of the nearest functions with own Locations on both sides, when it is the same l1 module: (module, below, above)."""
        got = []
        for step in (-1, 1):
            i = self.index[a] + step
            while 0 <= i < len(self.b.starts) and abs(i - self.index[a]) <= NEAR:
                if self.b.starts[i] in self.anchor:
                    got.append(self.b.starts[i])
                    break
                i += step
        if len(got) == 2 and self.anchor[got[0]] == self.anchor[got[1]] and self.anchor[got[0]].startswith('l1::'):
            return self.anchor[got[0]], got[0], got[1]
        return None

    def named(self, a):
        return self.type_of[a] | {x for x in self.mine(a)[1]}

    def paths(self, a):
        """assets: every path up the call graph first meets a function that shows assets. outside: none does."""
        if a in self.up_cache:
            return self.up_cache[a]
        seen, queue, ours, named, roots = {a}, [a], set(), set(), set()
        while queue and len(seen) < LIMIT:
            x = queue.pop()
            up = self.users(x)
            if not up:
                roots.add(x)
            for c in up - seen:
                seen.add(c)
                if c in self.core or c in self.hand and self.hand[c][0] == ME:
                    ours.add(c)
                elif self.named(c):
                    named |= self.named(c)
                else:
                    queue.append(c)
        out = 'many' if len(seen) >= LIMIT else 'outside' if not ours else 'mixed' if named or roots else ME
        self.up_cache[a] = out, named, ours
        return self.up_cache[a]

    def below(self, start):
        """Functions reached from assets whose every user is in assets or in this set, at any depth."""
        b = self.b
        held = collections.defaultdict(set)
        for f, us in b.slot_users.items():
            for u in us:
                held[u].add(f)
        seen, queue = set(start), list(start)
        while queue:
            x = queue.pop()
            for c in b.callees.get(x, set()) | b.takes.get(x, set()) | held[x]:
                if c not in seen and not self.named(c):
                    seen.add(c)
                    queue.append(c)
        found = seen - set(start)
        while True:
            bad = {a for a in found if not self.users(a) or self.users(a) - found - set(start)}
            if not bad:
                return found
            found -= bad

    def key_writer(self, a):
        """The key that a serialize_field instance writes; its only callers are writers of assets."""
        up, names = self.users(a), {k for k in spec.FIELDS if self.holds(a, k)}
        # The compact writer of the whole state holds the writer of SpotMeta inline in one unit.
        good = lambda u: self.own(u) and self.own(u)[0] == 'field-names' or 'SpotMeta' in self.b.names[u] and self.holds(u, 'spot_infos')  # noqa: E731
        return ' '.join(sorted(names)) if up and names and self.b.size[a] <= 420 and all(good(u) for u in up) else ''

    def population(self):
        b = self.b
        proved = {a for a, v in self.hand.items() if v[0] == ME}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in b.end}
        near = {a for a in b.starts if self.mine(a)[0]}
        out = self.core | proved | mine | near | set(self.hand) | set(self.ruled) | self.below(self.core | proved)
        out |= {a for a in b.starts if b.row[a].twin in self.twins or b.size[a] <= 420 and self.users(a) and self.key_writer(a)}
        owned = {a for a in out if self.decide(a)[0] == ME}
        return out | {x for x in self.around(owned) if x not in self.owners}

    def around(self, owned):
        """Functions that use, are used by, or stand next to one of these."""
        b, out = self.b, set()
        for a in owned:
            i = self.index[a]
            out |= self.users(a) | b.callees[a] | b.takes[a] | {b.starts[max(i - 1, 0)], b.starts[min(i + 1, len(b.starts) - 1)]}
        return out

    def decide(self, a):
        """-> decision, rule, evidence"""
        b = self.b
        owner, label = self.owners.get(a, ('', ''))
        name, _, tag = owner.partition('/')
        if a in self.hand:
            decision, needs, reason = self.hand[a]
            for n in needs.split():
                if not self.test(a, n):
                    raise SystemExit('%#x: decisions.tsv needs %s, the binary does not show it' % (a, n))
            return decision, 'by-hand', reason
        if self.own(a):
            return (ME, *self.own(a))
        if types := self.type_of[a]:
            got = {self.table.get(t, '') for t in types - TYPES}
            to = 'other:' + got.pop() if len(got) == 1 and '' not in got else 'other:' + name if name and name != ME else 'undecided'
            return to, 'derive-text', 'derive text names ' + ' '.join(sorted(types)) + '; owner by the type table' + ('' if to != 'undecided' else '; an owner of the type decides it')
        own, other = self.mine(a)
        lines = ' '.join('%s:%d' % x for x in own)
        if key := self.key_writer(a):
            if b.size[a] in spec.JSON_KEY:
                return 'library', 'field-key', 'serde_json serialize_field with the key %s and nothing else; the rulings of 2026-12-25 (group B2) leave this body to vendored-crates' % key
            return ME, 'field-key', 'serialize_field with the key %s written into it; the value is written inline and only code that writes SpotMeta or another type of assets calls it' % key
        if DROP.search(label) and not own:
            return 'library', 'drop-glue', 'drop glue made by the compiler (sysroot:core in RE-001-node115-function-owners)'
        where, named, ours = self.paths(a)
        if a in self.ruled and self.ruled[a]['strength'] != 'registered':
            r = self.ruled[a]
            how = 'RE-001-node115-open-lead-rulings: %s, %s' % (r['strength'], r['basis'])
            if r['strength'] in ('strong', 'proof', 'convention'):
                to = r['owner']
                return ME if to == ME else 'library' if to.startswith(('crate:', 'sysroot')) else 'other:' + to.split()[0], 'ruling', how + '; ' + r['evidence'][:200]
            if other:
                return 'other:open', 'mixed-lines', 'lines of ' + ' '.join(other[:4]) + '; assets does not use these files; ' + how
            return 'undecided', 'ruling', how + (', candidate ' + r['candidate'] if r['candidate'] else '') + '; the module of its source decides it'
        if self.run_of(a) and set(b.names[a]) & spec.OTHER_ENUMS and not own:
            return 'other:' + (name if name and name != ME else 'risk'), 'enum-text', 'writes the variants %s of an enum that the type table gives elsewhere' % ' '.join(sorted(set(b.names[a]) & spec.OTHER_ENUMS))
        twin = self.twins.get(b.row[a].twin)
        if twin and not other and own == self.mine(twin[0])[0] and (not tag or self.own(twin[0])[0] == 'field-names') and set(b.names[a]) & TYPES == set(b.names[twin[0]]) & TYPES:
            return ME, 'copy', 'same code outside operands, same lines and type names as %s, which shows assets' % hexes(twin)
        if tag and not (own and not other):
            only = ' '.join(sorted(self.expects.get(a, ())))
            return 'library', 'dependency', tag + ' code without a type, field or line of assets' + ('; it only passes the expecting text of ' + only if only else '')
        if own and not other and (not name or name == ME) and (g := self.library_shape(a)):
            return ME, 'closure', 'library generic (%s) with a closure of assets inlined: %s. By the convention of RE-001-node115-open-lead-rulings it goes with the closure' % (g, lines)
        if k := self.bracket(a):
            to = MODULE.get(k[0].removeprefix('l1::'), '')
            to = name if name and name != ME else to
            if to:
                return 'other:' + to, 'module-order', 'stands between %#x and %#x, both of module %s' % (k[1], k[2], k[0]) + ('; inlined lines ' + lines if own else '')
        if other:
            o = name if name and name != ME else ''
            return 'other:' + (o or 'open'), 'mixed-lines', 'lines of ' + ' '.join(other[:4]) + (' beside ' + lines if own else '') + ('' if o else '; assets does not use these files, so it is not a method of assets; whose it is stays open')
        if named and not ours and not own and not other and where != 'many':
            got = {self.table.get(t, 'info-api' if t.startswith('info_server/') else '') for t in named - TYPES}
            if len(got) == 1 and '' not in got and ME not in got and not named & TYPES:
                to = got.pop()
                if to in MODULE.values() or to in ('info-api', 'dex-registry', 'consensus', 'bridge', 'transport'):
                    return 'other:' + to, 'reached-type', 'every way up the call graph that names something first meets ' + ' '.join(sorted(named)[:4])
        if where == ME and not name and self.library_only(a):
            return 'library', 'library-lines', 'no window; its Locations are all library code'
        if where == ME and (not name or name == ME):
            return ME, 'reached-only', 'every path up the call graph ends in functions that show assets: ' + hexes(ours)
        if (m := spec.LABEL_TYPE.search(label)) and not own:
            to = self.table.get(m[1], '')
            if to and to != ME and to != 'constants':
                return 'other:' + to, 'label-type', 'the packet of its window reads it as code of %s, which the type table gives to %s; the function itself names no type' % (m[1], to)
        if name and name != ME:
            return 'other:' + name, 'owner-on-main', ('inlined lines ' + lines + ' only' if own else 'names no type, field or line of assets') + '; nothing in the binary gives it to assets'
        users = ' '.join(sorted(named)[:4])
        return 'undecided', 'no-evidence', ('only inlined lines ' + lines if own else 'no type, field or line of assets') + ('; reached from ' + users if users else '') + '; the module of its source decides it'

    def library_only(self, a):
        """Locations, and none of them first party."""
        return bool(self.b.locations.get(a)) and not self.locs[a]

    def library_shape(self, a):
        """The library generic around a closure: the function and every copy of it stand in the parts of .text that hold such instances."""
        place = lambda x: next((w for lo, hi, w in spec.LIBRARY if lo <= x <= hi), '')  # noqa: E731
        copies = self.same[self.b.row[a].twin]
        return place(a) if a not in spec.NOT_GENERIC and all(place(x) for x in copies) else ''

    def test(self, a, need):
        kind, _, v = need.partition(':')
        b = self.b
        if kind == 'paths':
            return self.paths(a)[0] == v
        if kind == 'calls':
            return int(v, 16) in b.callees[a]
        if kind == 'called-by':
            return int(v, 16) in self.users(a)
        if kind == 'named':  # the first functions with a name on the ways up include this type
            return v in self.paths(a)[1]
        if kind == 'line':
            return any('%s:%d' % x[:2] == v for x in self.locs[a])
        if kind == 'name':
            return self.holds(a, v)
        if kind == 'bracket':
            k = self.bracket(a)
            return bool(k) and k[0] == v
        if kind == 'run':
            return bool(self.run_of(a))
        if kind == 'twin':
            return b.row[a].twin == b.row[int(v, 16)].twin
        raise ValueError(need)

    def table_rows(self):
        rows = []
        for a in sorted(self.population()):
            decision, rule, evidence = self.decide(a)
            up = self.users(a)
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, re.sub(r'\s+', ' ', evidence), self.paths(a)[0], hexes(up),
                         ' '.join(sorted({'%s:%d' % x[:2] for x in self.locs[a]}))[:300]])
        return rows


def registry():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    # Only code windows are read here, so the registry of data windows and its evidence files stay out of it.
    load, data = byte_progress.load_registry, 'research/data-windows.json'
    byte_progress.load_registry = lambda root, path: {'evidence_sha256': {}, 'targets': {}} if str(path) == data else load(root, path)
    out = {}
    for w in byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)['windows']:
        if w.get('target') == 'node115':
            state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'unmatched'
            out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:150], state, w['end'])
    return out


def counted(r):
    return r['decision'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def part(rows, *keys):
    return {'functions': len(rows), 'bytes': size(rows)} | {k: group(rows, k) for k in keys}


def summarize(rows):
    count = [r for r in rows if counted(r)]
    main = lambda r: r['owner_on_main'].split('/')[0] == ME  # noqa: E731
    good = ('raw-equal', 'relocation-qualified')
    undecided = [r for r in rows if r['decision'] == 'undecided']
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count, 'rule', 'compare_state'),
            'registered_under_assets': part([r for r in rows if main(r)], 'compare_state', 'decision'),
            'owned_but_registered_elsewhere': part([r for r in count if r['owner_on_main'] and not main(r)], 'owner_on_main'),
            'owned_without_a_window': [r['start'] for r in count if r['compare_state'] == 'none'],
            'owned_with_a_window_that_differs': [r['start'] for r in count if r['compare_state'] not in good and r['compare_state'] != 'none'],
            'registered_under_assets_owned_by_another': part([r for r in rows if main(r) and r['decision'] not in (ME, 'undecided')], 'decision'),
            'undecided_with_a_window_under_assets': part([r for r in undecided if main(r)], 'rule'),
            'undecided_with_a_window_that_differs': [r['start'] for r in undecided if r['compare_state'] == 'unmatched'],
            'undecided_without_a_window': part([r for r in undecided if not r['owner_on_main']], 'rule')}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def still_open(rows):
    """Owned or undecided functions that no exact or relocation-qualified window covers."""
    left = [r for r in rows if (counted(r) or r['decision'] == 'undecided') and r['compare_state'] not in ('raw-equal', 'relocation-qualified')]
    keys = ['decision', 'start', 'end', 'bytes', 'compare_state', 'rule', 'evidence']
    return text(keys, [[r[k] for k in keys] for r in sorted(left, key=lambda r: (r['decision'], -int(r['bytes']), int(r['start'], 16)))])


def moves(rows):
    """Proposed owner changes. No window is moved by this packet."""
    out = []
    for r in rows:
        if r['owner_on_main'] and r['decision'] != 'undecided':
            mine = r['owner_on_main'].split('/')[0] == ME
            if counted(r) and r['owner_on_main'] != ME or not counted(r) and mine and not (r['decision'] == 'library' and '/' in r['owner_on_main']):
                out.append([r['start'], r['bytes'], r['owner_on_main'], ME if counted(r) else r['decision'].removeprefix('other:'), r['rule'], r['evidence']])
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'rule', 'evidence'], out)


def write():
    reg = registry()
    d = Decider(features.Binary(), {a: v[:2] for a, v in reg.items()})
    rows, table = [], d.table_rows()
    inside = {int(r[0], 16) for r in table}
    # Registered functions outside the table whose owner the decisions look at: next to, used by or using an owned one, or standing in a run.
    near = {a for a in d.around({int(r[0], 16) for r in table if r[3] == ME}) | {a for a in d.b.starts if d.b.size[a] > 170 and d.expects.get(a) or d.run_of(a)} if a in reg and a not in inside}
    (HERE / 'registered.tsv').write_text(text(['start', 'owner_on_main', 'label_on_main'], [['%#x' % a, reg[a][0], reg[a][1] if DROP.search(reg[a][1]) else ''] for a in sorted(near)]))
    for r in table:
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[3] in (None, int(r[1], 16)), 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows))
    (HERE / 'moves.tsv').write_text(moves(rows))
    (HERE / 'summary.json').write_text(json.dumps(summarize(rows), indent=2) + '\n')
    print(json.dumps(summarize(rows), indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
