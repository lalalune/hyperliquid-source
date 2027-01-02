#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to assets. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, moves.tsv, differences.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The rules (R1 to R7, P) are those of RE-001-node115-ownership-rules. A weak row never changes an owner and is never counted. The binary is read as data and
never run. The registry gives the owner on main, the compare state and the label; no function is owned because main says so. New code, MIT.
"""
import collections, csv, fnmatch, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import bodykeys, features, receiver, spec, state, windows  # noqa: E402,E401

ME = spec.ME
TYPES = set(spec.TYPES)
ITEMS = ROOT / 'research/work-items'
RULES = ITEMS / 'RE-001-node115-ownership-rules'
UTILITY = re.compile(r'(?:base|global_constants)/|l1/src/(?:qtys|asset)/')  # files whose lines always travel (rule R5a)
SETTLED = ('reviewed', 'file', 'path', 'payload')  # bases of type-owners.tsv that count as strong (step T4)
NOW = {ME, 'info-api', 'action-dispatch', 'staking', 'evm-rpc', 'abci', 'vaults'}  # components of one session; every other owner has to agree to a move first
LIB, CORE = 'foundation/vendored-crates', 'foundation/rust-core'
DROP = re.compile(r'drop_in_place|drop glue|\bDrop of\b|as Drop')
MODULE = {'exchange': 'exchange', 'clearinghouse': 'risk', 'spot_clearinghouse': 'risk', 'book': 'orderbook', 'bole': 'l1-shared', 'abci': 'abci', 'vault': 'vaults', 'action': 'action-wire',
          'c_staking': 'staking', 'staking': 'staking', 'evm': 'evm', 'fee_tracker': 'fees'}
LIMIT = 600
COLUMNS = 'start end bytes decision rule strength how evidence lead paths users locations owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:12]


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def read(name):
    return table(HERE / name)


def hexes(s, n=4):
    return ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['rule'], r['strength'], r['needs'], r['reason'])
    return out


def key_rows():
    """start -> (type, read or written, keys) from keys.tsv. The keys are looked for in the body each time (bodykeys.py)."""
    return {int(a, 16): (r['type'], r['how'], r['keys'].split()) for r in read('keys.tsv') for a in r['starts'].split()}


def published():
    """start -> row of effects.tsv, the answer of the ownership rules for this function. The answers of round three that are not in that table come from their own."""
    out = {int(r['address'], 16): r | {'from': 'effects.tsv'} for r in table(RULES / 'effects.tsv')}
    for r in table(RULES / 'answers-round-3.tsv'):
        if r['answer'] != 'open':
            out.setdefault(int(r['address'], 16), r | {'evidence': r['reason'], 'from': 'answers-round-3.tsv'})
    return out


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label)"""
        self.b, self.owners, self.hand, self.ruled, self.keyed = b, owners, hand(), published(), key_rows()
        self.index = {a: i for i, a in enumerate(b.starts)}
        self.type_of = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        self.locs = {a: b.first_party(a) for a in b.starts}
        rows = table(ITEMS / 'RE-001-node115-function-owners/type-owners.tsv')
        self.table = {r['type']: (r['owner'].removeprefix('component:'), 'strong' if r['basis'] in SETTLED else 'probable') for r in rows}
        for t in spec.TYPES:
            if self.table.get(t, ('',))[0] != ME:
                raise SystemExit('type-owners.tsv does not give %s to assets' % t)
        self.table |= spec.PEER_TYPES | {t: (ME, 'probable') for t in spec.HELD}
        self.travels = {(r['file'], int(r['line'])) for r in table(RULES / 'travelling-lines.tsv')}
        self.parts = [(c['id'], c['patterns']) for c in json.loads((ROOT / 'research/components.json').read_text(encoding="utf-8"))['components']]
        self.path_of = {}
        self.lines = {a: self.at_home(a) for a in b.starts}
        # A file travels if functions that hold a line of it also hold own lines of two other components (rule R5a).
        beside = collections.defaultdict(set)
        for a in b.starts:
            for f in {x[0] for x in self.locs[a]}:
                beside[f] |= {c for c in self.lines[a] if c != self.component(f)}
        self.far = {f for f, c in beside.items() if len(c) >= 2 or UTILITY.match(f)}
        self._private()
        # A function that passes &dyn Expected holds the vtable whose fourth entry is the expecting function of a visitor.
        self.expects = collections.defaultdict(set)
        for a in b.starts:
            t = self.type_of[a] | self.priv.get(a, set())
            if t and b.size[a] < 200:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.expects[u] |= t
        for a, (t, how, keys) in self.keyed.items():
            if not bodykeys.holds(b, a, how, keys):
                raise SystemExit('%#x: keys.tsv says that %s are %s; the body does not show it' % (a, ' '.join(keys), how))
        self.kind, self.byte_names, self.up_cache = {}, {}, {}
        self.receivers = receiver.Receivers(b, b.starts)
        self.state = state.decided()
        self.core = {a for a in b.starts if self.own(a)}
        self.same = collections.defaultdict(list)
        for r in b.rows:
            self.same[r.twin].append(r.start)

    def component(self, path):
        """The path rule of research/components.json: the first component with a matching pattern, the longest pattern first."""
        if path not in self.path_of:
            p = path.replace('/src/', '/', 1)
            self.path_of[path] = max(((len(g), c) for c, gs in self.parts for g in gs if fnmatch.fnmatchcase(p, g)), default=(0, ''))[1]
        return self.path_of[path]

    def at_home(self, a):
        """component -> first-party lines of the function that do not travel"""
        out = collections.defaultdict(set)
        for x in self.locs[a]:
            if not UTILITY.match(x[0]) and (x[0], x[1]) not in self.travels:
                out[self.component(x[0])].add((x[0], x[1]))
        return dict(out)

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
        """Locations in files of assets, travelling ones included."""
        return sorted({(x[0], x[1]) for x in self.locs[a] if x[0].startswith(spec.FILES)})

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
        if len(key) > 4 and {key[:16], key[:8 if len(key) >= 8 else 4]}.intersection(names) and any(len(n) >= 3 and key.endswith(n) for n in names):
            return True
        return len(key) >= 6 and any(t.startswith(key[:16]) for t in self.heads(a))

    def own(self, a):
        """(rule, strength, how, evidence) when the body itself shows assets, else None."""
        if a not in self.kind:
            self.kind[a] = self._own(a) if a not in self.state else ('R4', 'probable', 'state', self.on_state(a)) if state.OWNER[self.state[a][0]] == ME else None
        return self.kind[a]

    def keys_of(self, a, table):
        """The type of `table` whose field or variant names the body holds together."""
        if 60 < self.b.size[a] <= 2600 and not any(len(n) >= 8 and n[0].isupper() and self.table.get(n) and n not in TYPES for n in self.b.names[a]):
            for t, keys in table:
                if all(k[1:] not in self.b.names[a] if k[0] == '!' else self.holds(a, k) for k in keys):
                    return t, keys
        return None

    def _own(self, a):
        b, types, names = self.b, self.type_of[a], set(self.b.names[a])
        weakest = lambda ts: 'probable' if any(self.table[t][1] == 'probable' for t in ts) else 'strong'  # noqa: E731
        if types:
            if types <= TYPES:
                return 'R1', weakest(types), 'derive-text', 'derive text names ' + ' '.join('%s (%s)' % (t, spec.TYPES[t].split(';')[0]) for t in sorted(types))
            return None
        if a in self.priv:
            return 'R1', 'strong', 'private-quantity', 'formats a text about ' + ' '.join(sorted(self.priv[a])) + ', a private type of the quantities'
        if self.lines[a]:
            if set(self.lines[a]) != {ME}:
                return None
            r = self.ruled.get(a)
            if r and r['strength'] == 'weak' and r['evidence'].startswith('its own line says'):
                return None  # a published reading puts it into another module (rule R5a)
            at = sorted(self.lines[a][ME])
            return ('R5a', 'probable' if any(x[0] in self.far for x in self.locs[a]) else 'strong', 'own-line',
                    'own source line%s ' % ('s' if len(at) > 1 else '') + ' '.join('%s:%d' % x for x in at[:3]) + '; no line of another component that stays at home')
        if a in self.keyed:
            t, how, keys = self.keyed[a]
            return None if self.table[t][0] != ME else ('R1', weakest([t]), 'letter-keys', '%s the keys of %s: %s' % ('compares its input with' if how == 'read' else 'writes', t, ' '.join(keys)))
        if b.size[a] <= 64 and names and names <= TYPES:
            return 'R1', weakest(names), 'type-name', 'newtype code that passes the type name ' + ' '.join(sorted(names))
        # Two short type names; the second is the marker Perp, Spot or the like. Cut pieces of one letter are left out.
        full = {n for n in names if len(n) > 1}
        if 120 <= b.size[a] <= 330 and full and full <= spec.QUANTITY:
            return 'R1', 'strong', 'quantity-text', 'writes the debug text of ' + ' '.join(sorted(full))
        expected = self.expects.get(a, set())
        if b.size[a] > 170 and expected and (expected <= set(spec.PRIV) or expected <= TYPES and '/' not in self.owners.get(a, ('',))[0]):
            return 'R1', 'strong', 'expecting', 'visitor or reader with the expecting text of ' + ' '.join(sorted(expected))
        if got := self.keys_of(a, spec.KEYS):
            return 'R1', weakest([got[0]]), 'field-names', 'uses the field names of %s: %s' % (got[0], ' '.join(k for k in got[1] if k[0] != '!'))
        r = self.ruled.get(a)
        if '/' not in self.owners.get(a, ('',))[0] and not (r and r['strength'] != 'weak' and r['owner_under_rules'] != ME) and (got := self.receivers.method(a)):
            return 'R4', 'probable', 'receiver', 'works on one %s (%s) and no other state: %s' % got
        return None

    def bracket(self, a):
        """The component of the nearest functions with own lines on both sides, at most 20,000 bytes apart: (component, below, above). A lead."""
        got = []
        for step in (-1, 1):
            i = self.index[a] + step
            while 0 <= i < len(self.b.starts) and abs(self.b.starts[i] - a) <= 20000 + self.b.size[a]:
                if len(self.lines[self.b.starts[i]]) == 1:
                    got.append(self.b.starts[i])
                    break
                i += step
        if len(got) == 2 and got[1] - self.b.end[got[0]] - self.b.size[a] <= 20000:
            one, two = (next(iter(self.lines[x])) for x in got)
            if one == two:
                return one, got[0], got[1]
        return None

    def named(self, a):
        return self.type_of[a] | {c for c in self.lines[a] if c != ME}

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

    def population(self):
        b = self.b
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in b.end}
        ruled = {a for a, r in self.ruled.items() if ME in (r['owner_on_main'].split('/')[0], r['owner_under_rules'].split('/')[0], r['lead'])}
        leads = {int(r['address'], 16) for r in table(ITEMS / 'RE-001-node115-open-lead-rulings/rulings.tsv') if r['table'] == ME}
        near = {a for a in b.starts if self.mine(a) or self.run_of(a)}
        out = self.core | mine | ruled | leads | near | set(self.hand) | self.below(self.core)
        out |= {a for a in b.starts if not self.type_of[a] and self.keys_of(a, spec.PEER_KEYS)}
        return out | {x for a in self.core for x in b.callees[a] | b.takes[a] | self.users(a) if x not in self.owners}

    def lead(self, a):
        """Signs that never decide: place, callers, a travelling line, the label of a packet."""
        out = []
        r = self.ruled.get(a)
        if r and r['lead'] != '-':
            out.append('rules: ' + r['lead'])
        if k := self.bracket(a):
            out.append('place: %s between %#x and %#x' % k)
        if r := self.run_of(a):
            out.append('place: run %#x..%#x of assets' % r[:2])
        where, named, ours = self.paths(a)
        if where == ME:
            out.append('callers: only assets, ' + hexes(ours, 2))
        elif named and not ours:
            out.append('callers: ' + ' '.join(sorted(named)[:3]))
        return '; '.join(out)

    def decide(self, a):
        """-> decision, rule, strength, how, evidence. Equal bodies get equal answers: a weak row takes the answer of its strongest equal body."""
        one = self.alone(a)
        if one[2] != 'weak' or self.owners.get(a, ('',))[0].count('/'):
            return one
        best = {}
        for x in self.same[self.b.row[a].twin]:
            if x != a and self.shape(x) == self.shape(a):
                r = self.alone(x)
                if r[2] != 'weak':
                    best.setdefault(r[0], (x, r))
        if len(best) == 1:
            (to, (x, r)), = best.items()
            return to, r[1], r[2], 'equal-body', 'equal body of %#x, which %s' % (x, r[4])
        return one

    def circular(self, a, r):
        """The row rests on an equal body that shows nothing itself."""
        m = re.search(r'as (0x[0-9a-f]+), which shows', r['evidence'])
        return bool(m) and not self.own(int(m[1], 16)) and self.ruled.get(int(m[1], 16), {}).get('strength', 'weak') == 'weak'

    def shape(self, a):
        b = self.b
        return (sorted({x[:2] for x in self.locs[a]}), sorted(b.names[a]), sorted(b.types[a]), sorted(map(str, (b.row[c].twin for c in b.callees[a] if c in b.row))))

    def alone(self, a):
        owner, label = self.owners.get(a, ('', ''))
        name, _, tag = owner.partition('/')
        if a in self.hand:
            decision, rule, strength, needs, reason = self.hand[a]
            for n in needs.split():
                if not self.test(a, n):
                    raise SystemExit('%#x: decisions.tsv needs %s, the binary does not show it' % (a, n))
            return decision, rule, strength, 'by-hand', reason
        if a in self.state and state.OWNER[self.state[a][0]] != ME:
            return 'other:' + state.OWNER[self.state[a][0]], 'R4', 'probable', 'state', self.on_state(a) + '; a line of assets in it is inlined'
        if self.own(a):
            return (ME, *self.own(a))
        r = self.ruled.get(a)
        if types := self.type_of[a]:
            got = {self.table.get(t, ('', '')) for t in types}
            if len({g[0] for g in got}) == 1 and '' not in {g[0] for g in got}:
                return ('other:' + next(iter(got))[0], 'R1', 'probable' if 'probable' in {g[1] for g in got} else 'strong', 'derive-text',
                        'derive text names ' + ' '.join(sorted(types)) + '; owner by type-owners.tsv' + (' and types.tsv of the rules' if types & set(spec.PEER_TYPES) else ''))
        elif a in self.keyed:
            t, how, keys = self.keyed[a]
            to, strength = self.table[t]
            few = len(keys) < 3 and all(len(k) == 1 for k in keys)
            return 'other:' + to, 'R1', 'probable' if few else strength, 'letter-keys', '%s the keys of %s: %s' % ('compares its input with' if how == 'read' else 'writes', t, ' '.join(keys))
        elif self.b.size[a] <= 64 and self.b.names[a] and all(self.table.get(n, ('',))[0] not in ('', ME) for n in self.b.names[a]) and len(self.b.names[a]) == 1:
            t = next(iter(self.b.names[a]))
            return 'other:' + self.table[t][0], 'R1', self.table[t][1], 'type-name', 'newtype code that passes the type name ' + t
        elif got := self.keys_of(a, spec.PEER_KEYS):
            to, strength = self.table[got[0]]
            return 'other:' + to, 'R1', strength, 'field-names', 'uses the field names of %s: %s' % (got[0], ' '.join(k for k in got[1] if k[0] != '!'))
        if len(self.lines[a]) == 1 and not types and ME not in self.lines[a]:
            to, at = next(iter(self.lines[a].items()))
            return 'other:' + to, 'R5a', 'probable' if any(x[0] in self.far for x in self.locs[a]) else 'strong', 'own-line', 'own source line ' + ' '.join('%s:%d' % x for x in sorted(at)[:3])
        if r and r['strength'] != 'weak' and not self.circular(a, r):
            to = r['owner_under_rules']
            return ('other:' if to != ME else '') + to, r['rule'], r['strength'], 'rules', r['from'] + ': ' + r['evidence']
        why = 'no type, key or line of its own'
        if r and r['evidence'].startswith('its own line says'):
            why = r['evidence'].split(': ne)')[0] + ')'
        elif self.lines[a] or types:
            why = 'several owners: ' + ' '.join(sorted(types) + ['%s:%d' % sorted(v)[0] for v in self.lines[a].values()])[:200]
        elif self.mine(a):
            why = 'only travelling lines ' + ' '.join('%s:%d' % x for x in self.mine(a)[:4])
        if tag:
            return 'library', 'R7', 'weak', 'tag-on-main', '%s code on main; %s' % (tag, why)
        if name and name != ME:
            return 'other:' + name, 'R7', 'weak', 'owner-on-main', why + '; the owner on main stays'
        return 'undecided', 'R7', 'weak', 'no-evidence', why + ('; the owner on main stays' if name else '; no window') + '. A type, key set, line or receiver decides it'

    def on_state(self, a):
        return 'works on %s, its argument %s (state.tsv)' % self.state[a]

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
        if kind == 'run':
            return bool(self.run_of(a))
        if kind == 'twin':
            return b.row[a].twin == b.row[int(v, 16)].twin
        raise ValueError(need)

    def table_rows(self):
        rows = []
        for a in sorted(self.population()):
            decision, rule, strength, how, evidence = self.decide(a)
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, strength, how, re.sub(r'\s+', ' ', evidence), self.lead(a) if strength == 'weak' else '',
                         self.paths(a)[0], hexes(self.users(a)), ' '.join(sorted({'%s:%d' % x[:2] for x in self.locs[a]}))[:300]])
        return rows


def counted(r):
    """Shown to be assets by the body or by a published ruling. A window under assets is no evidence, so weak.tsv is not counted."""
    return r['decision'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def part(rows, *keys):
    return {'functions': len(rows), 'bytes': size(rows)} | {k: group(rows, k) for k in keys}


def on_main(r):
    return r['owner_on_main'].split('/')[0] == ME


def goal(r):
    return r['decision'].removeprefix('other:')


def waits(r):
    """The change needs the yes of the session that owns the other side, or that session makes it."""
    return r['start'] in spec.AGREED or not {r['owner_on_main'], goal(r)} <= NOW


def moving(r):
    """A strong or probable row whose owner on main is another one, with assets on either side."""
    return bool(r['owner_on_main']) and r['strength'] != 'weak' and goal(r) != r['owner_on_main'] and (counted(r) or on_main(r))


GOOD = ('raw-equal', 'relocation-qualified')


def summarize(rows):
    count = [r for r in rows if counted(r)]
    unsettled = [r for r in rows if r['decision'] == 'undecided']
    move = [r for r in rows if moving(r)]
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count, 'strength', 'rule', 'how', 'compare_state'),
            'owned_without_a_matching_window': [r['start'] for r in count if r['compare_state'] not in GOOD],
            'registered_under_assets': part([r for r in rows if on_main(r)], 'compare_state', 'decision'),
            'undecided_with_a_window_under_assets': part([r for r in unsettled if r['owner_on_main']]) | {'window_differs': [r['start'] for r in unsettled if r['compare_state'] == 'unmatched']},
            'undecided_without_a_window': part([r for r in unsettled if not r['owner_on_main']]),
            'moves_into_assets': part([r for r in move if counted(r) and not waits(r)], 'owner_on_main'),
            'moves_out_of_assets': part([r for r in move if not counted(r) and not waits(r)], 'decision'),
            'moves_that_wait_for_another_session': part([r for r in move if waits(r)], 'owner_on_main', 'decision')}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def pick(rows, keys):
    return text(keys, [[r[k] for k in keys] for r in rows])


def still_open(rows):
    """Owned functions that no exact or relocation-qualified window covers, largest first."""
    left = [r for r in rows if counted(r) and r['compare_state'] not in GOOD]
    return pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'rule', 'strength', 'evidence'])


def weak(rows):
    """Functions that nothing in the body gives to a component: registered under assets, or without a window. Not counted."""
    return pick([r for r in rows if r['decision'] == 'undecided'], ['start', 'end', 'bytes', 'owner_on_main', 'compare_state', 'evidence', 'lead', 'paths', 'users'])


def moves(rows):
    """Owner changes that a strong or probable row asks for. now: may be moved, both sides belong to one session; peer: needs the yes of the session that owns the other side."""
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'scope', 'rule', 'strength', 'evidence'],
                [[r['start'], r['bytes'], r['owner_on_main'], goal(r), 'peer' if waits(r) else 'now', r['rule'], r['strength'], r['evidence']] for r in rows if moving(r)])


def differences(rows, ruled):
    """The answers of the ownership rules against this table: every function that one side gives to assets with a sign and the other does not."""
    out = []
    for r in rows:
        e = ruled.get(int(r['start'], 16))
        there = e and e['owner_under_rules'] == ME and e['strength'] != 'weak'
        if bool(there) != counted(r):
            out.append([r['start'], r['bytes'], '%s (%s, %s)' % (goal(r), r['rule'], r['strength']),
                        '%s (%s, %s)' % (e['owner_under_rules'], e['rule'], e['strength']) if e else 'no row', r['evidence']])
    return text(['start', 'bytes', 'here', 'effects', 'evidence_here'], out)


def write():
    reg = windows.Registry()
    b = features.Binary()
    state.proved(b)
    d = Decider(b, reg.owners())
    rows, now = [], d.table_rows()
    inside = {int(r[0], 16) for r in now}
    # Registered functions outside the table whose owner the decisions look at: those that an owned function uses or is used by.
    near = {x for a in d.core for x in b.callees[a] | b.takes[a] | d.users(a)} | {a for a in b.starts if b.size[a] > 170 and d.expects.get(a)}
    (HERE / 'registered.tsv').write_text(text(['start', 'owner_on_main'], [['%#x' % a, reg.owner(a)] for a in sorted(near) if a in reg.rows and a not in inside]), encoding="utf-8")
    for r in now:
        a = int(r[0], 16)
        rows.append(r + [reg.owner(a), reg.state(a, b.image.read('.text', a, b.size[a])), reg.rows[a]['label'] if a in reg.rows else ''])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows), encoding="utf-8")
    rows = read('inventory.tsv')
    for name, make in (('open.tsv', still_open), ('weak.tsv', weak), ('moves.tsv', moves)):
        (HERE / name).write_text(make(rows), encoding="utf-8")
    (HERE / 'differences.tsv').write_text(differences(rows, d.ruled), encoding="utf-8")
    (HERE / 'summary.json').write_text(json.dumps(summarize(rows), indent=2) + '\n', encoding="utf-8")
    print(json.dumps(summarize(rows), indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
