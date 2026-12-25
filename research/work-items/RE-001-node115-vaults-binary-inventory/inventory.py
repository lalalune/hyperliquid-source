#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to vaults. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, moves.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The binary is read as data and never run. The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features, rules  # noqa: E402,E401
from spec import SPEC  # noqa: E402
features.scan.CACHE = ROOT / 'work/vaults-binary-inventory/scan.pkl'

TYPES = set(SPEC['vaults']['roots'])
FILES = tuple(SPEC['vaults']['files'])
STATE = 'struct UserState with 4 elements'
KEYS = [  # field or variant names that occur together only for one type of the component
    ('Vault', {'vault_user', 'is_closed', 'allow_deposits'}), ('Vault', {'vault_us', 'relation', 'user_sta'}),
    ('SubAccountTracker', {'user_to_sub_accounts', 'sub_account_to_master'}), ('ParentVaultState', {'mptc', 'ptc'}),
    ('VaultRelationship', {'normal', 'child', 'parent'}), ('VaultRelationship', {'VaultRelationship', 'Child'}),
    ('VaultRelationship', {'childAddresses'}), ('VaultSpotMode', {'D', 'U'})]
FIELDS = set('name description vault_user leader user_states create_time leader_commission is_closed relationship lockup_duration allow_deposits s n m f b o v l '
             'user_to_sub_accounts sub_account_to_master'.split())
OWNERSHIP = 'ownershi'  # first eight bytes of the first field name of the user state of a Vault
TAGGED = re.compile(r'(?:adjacently|internally) tagged enum (\w+)')
LIMIT = 600
COLUMNS = 'start end bytes decision evidence found_by paths users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:8]


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['paths'], r['reason'])
    return out


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label). Only the default owner of a function is taken from it, never the evidence."""
        self.b, self.owners, self.hand = b, owners, hand()
        self.rules = rules.run(b, 'vaults')
        self.anchors = rules.anchors('vaults')
        self.type_of = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        for a, texts in b.texts.items():
            for t in texts:
                if m := TAGGED.fullmatch(t):
                    self.type_of[a] = self.type_of[a] | {m[1]}
        self.state = {a for a in b.starts if 'UserState' in self.type_of[a] and self.holds_state(a)}
        # A function that passes &dyn Expected holds the vtable whose fourth entry is the expecting function of a visitor.
        self.expects = collections.defaultdict(set)
        for a, t in self.type_of.items():
            if t and b.size[a] < 64:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.expects[u].add(a)
        self.state_text = {e for u in self.state for x in {u} | b.callees[u] for e in self.expects.get(x, ()) if 'UserState' in self.type_of[e]}
        self.kind = {}
        # Serializers of vaults: they name the component by field names, and hold no derive text (only readers do).
        self.writers = {a for a in b.starts if self.own(a).startswith('uses the names of Vault: ') or self.own(a).startswith('uses the names of SubAccountTracker: ')}

    def holds_state(self, a):
        """The function uses the derive text of the user state of a Vault, as an address in .rodata or as a &str in .data.rel.ro."""
        im = self.b.image
        for _, _, to, _ in self.b.row[a].refs:
            if to is not None and im.inside('.data.rel.ro', to, 16) and im.slice_at(to) == STATE:
                return True
            if to is not None and im.inside('.rodata', to, 48) and im.read('.rodata', to, len(STATE)) == STATE.encode():
                return True
        return False

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def files(self, a):
        return {x[0] for x in self.b.first_party(a) if not re.match(rules.UTILITY, x[0])}

    def own(self, a):
        """What in the function itself names vaults, and nothing else; '' if there is nothing."""
        if a not in self.kind:
            self.kind[a] = self._own(a)
        return self.kind[a]

    def _own(self, a):
        types, files = self.type_of[a], self.files(a)
        if a in self.state or a in self.state_text:
            return 'names the user state of a Vault (struct UserState with 4 elements, the one that holds an Ownership)'
        if types:
            return 'names ' + ' '.join(sorted(types)) if types <= TYPES else ''
        if files:
            return 'every Location is in ' + ' '.join(sorted(files)) if all(f.startswith(FILES) for f in files) else ''
        if a in self.anchors:
            return 'anchor: ' + self.anchors[a]['what it does'] + ' (' + self.anchors[a]['packet that shows it'] + ')'
        expected = set().union(*(self.type_of[e] for e in self.expects[a])) if a in self.expects else set()
        if self.b.size[a] > 200 and expected:
            if expected <= TYPES:
                return 'visitor code with the expecting text of ' + ' '.join(sorted(expected))
            if self.expects[a] <= self.state_text:
                return 'visitor code with the expecting text of the user state of a Vault'
        names = set(self.b.names[a])
        for t, keys in KEYS:
            if keys <= names:
                return 'uses the names of %s: %s' % (t, ' '.join(sorted(keys)))
        if names == {OWNERSHIP}:
            return 'field reader of the user state of a Vault (key ownership)'
        return ''

    def core(self, a):
        return a not in self.hand and bool(self.own(a)) or a in self.hand and self.hand[a][0] == 'vaults' and self.hand[a][1] == 'any'

    def named(self, a):
        return self.type_of[a] | self.files(a)

    def paths(self, a):
        """vaults: every path up the call graph first meets a function that names vaults. outside: none does."""
        seen, queue, ours, named, roots = {a}, [a], set(), set(), set()
        while queue and len(seen) < LIMIT:
            x = queue.pop()
            up = self.users(x)
            if not up:
                roots.add(x)
            for c in up - seen:
                seen.add(c)
                if self.core(c):
                    ours.add(c)
                elif self.named(c):
                    named |= self.named(c)
                else:
                    queue.append(c)
        if len(seen) >= LIMIT:
            return 'many', named
        return ('outside' if not ours else 'mixed' if named or roots else 'vaults'), named

    def below(self, start):
        """Functions reached from vaults whose every user is in vaults or in this set, at any depth."""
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

    def field(self, a):
        """The key that a serde serialize_field instance writes for a serializer of vaults, its only kind of caller. As in the bridge inventory."""
        up, names = self.users(a), FIELDS & set(self.b.names[a])
        return ' '.join(sorted(names)) if up and names and self.b.size[a] <= 407 and up <= self.writers else ''

    def population(self):
        core = {a for a in self.b.starts if self.core(a) or self.own(a)}
        proved = {a for a, v in self.hand.items() if v[0] == 'vaults'}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == 'vaults' and a in self.b.end}
        return core | set(self.rules.why) | self.below(core | proved) | mine | set(self.hand)

    def decide(self, a):
        """-> decision, evidence, paths"""
        where, named = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        ends = {'vaults': 'every path up the call graph ends in a function that names vaults', 'outside': 'no path up the call graph meets vaults first',
                'mixed': 'its users are functions of vaults and others', 'many': 'used from more than %d functions' % LIMIT}[where]
        if named and where in ('outside', 'mixed'):
            ends += '; named users: ' + ' '.join(sorted(named)[:4])
        if a in self.hand:
            decision, expected, reason = self.hand[a]
            if expected not in ('any', where):
                raise SystemExit('%#x: decisions.tsv says %s, the call graph says %s' % (a, expected, where))
            return decision, reason, where
        if self.core(a):
            return 'vaults', self.own(a), where
        here = self.named(a)
        if self.field(a):
            return 'vaults', 'serialize_field with the key %s written into it; only serializers of vaults call it' % self.field(a), where
        if tag:
            return 'library', '%s code; ' % tag + ends, where
        if name == 'vaults':
            return ('vaults', ends, where) if where == 'vaults' and not here else ('undecided', ends, where)
        if not name:
            return 'undecided', 'no registered window; ' + ' '.join(sorted(here)[:4]) + '; ' + ends, where
        why = self.rules.why.get(a, {})
        if here:
            return 'other:' + name, 'names ' + ' '.join(sorted(here)[:4]) + '; ' + ends, where
        if where == 'vaults':
            return 'other:' + name, 'generic code of its owner that only vaults uses; it names no type, file or field of vaults', where
        return 'other:' + name, 'names no type, file or field of vaults' + ('; it only passes the name ' + why['type-name'] if 'type-name' in why else '') + '; ' + ends, where

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, evidence, where = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, re.sub(r'\s+', ' ', evidence), ' '.join(sorted(self.rules.why.get(a, ()))) or
                         ('registry' if self.owners.get(a, ('',))[0].startswith('vaults') else 'call graph'), where,
                         ' '.join('%#x' % x for x in up[:4]) + (' and %d more' % (len(up) - 4) if len(up) > 4 else '')])
        return rows


def registry():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    out = {}
    for w in byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)['windows']:
        if w.get('target') == 'node115':
            state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'unmatched'
            out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:150], state, w['end'])
    return out


def counted(r):
    return r['decision'] == 'vaults' or r['decision'] == 'undecided' and r['owner_on_main'] == 'vaults'


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'].split('/')[0] == 'vaults']
    left = [r for r in mine if not counted(r)]
    new = [r for r in count if r['owner_on_main'].split('/')[0] != 'vaults']
    states = collections.Counter(r['compare_state'] for r in count)
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': {'functions': len(count), 'bytes': size(count), 'states': dict(sorted(states.items())), 'undecided_among_them': [r['start'] for r in count if r['decision'] == 'undecided']},
            'registered_under_vaults': {'functions': len(mine), 'bytes': size(mine), 'states': group(mine, 'compare_state')},
            'registered_under_vaults_not_owned': {'functions': len(left), 'bytes': size(left), 'decisions': group(left, 'decision')},
            'owned_but_registered_elsewhere': {'functions': len(new), 'bytes': size(new), 'owners': group(new, 'owner_on_main')},
            'owned_without_a_window': [r['start'] for r in count if r['compare_state'] == 'none'],
            'undecided_and_not_counted': [r['start'] for r in rows if r['decision'] == 'undecided' and not counted(r)]}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def pick(rows, columns):
    return text(columns, [[r[k] for k in columns] for r in rows])


def still_open(rows):
    left = [r for r in rows if counted(r) and r['compare_state'] not in ('raw-equal', 'relocation-qualified')]
    return pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'decision'])


def moves(rows):
    """Proposed owner changes. No window is moved by this packet."""
    out = []
    for r in rows:
        mine = r['owner_on_main'].split('/')[0] == 'vaults'
        if counted(r) != mine or counted(r) and '/' in r['owner_on_main']:
            to = 'vaults' if counted(r) else r['decision'].removeprefix('other:')
            if r['owner_on_main']:
                out.append([r['start'], r['bytes'], r['owner_on_main'], to, r['evidence']])
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'evidence'], out)


def users_without_window(b, d, rows, registered):
    """Functions without a registered window that call or take the address of an owned one; the table must decide each."""
    mine = {int(r['start'], 16) for r in rows if counted(r)}
    out = [a for a in b.starts if a not in registered and a not in mine and (b.callees[a] | b.takes[a]) & mine]
    assert set(out) <= {int(r['start'], 16) for r in rows}, 'an undecided user without a window'
    return ['%#x' % a for a in out]


def write():
    reg = registry()
    b = features.Binary()
    d = Decider(b, {a: v[:2] for a, v in reg.items()})
    rows = []
    for r in d.table():
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[3] in (None, int(r[1], 16)), 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows))
    (HERE / 'moves.tsv').write_text(moves(rows))
    summary = summarize(rows) | {'users_of_owned_functions_without_a_window': users_without_window(b, d, rows, reg)}
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
