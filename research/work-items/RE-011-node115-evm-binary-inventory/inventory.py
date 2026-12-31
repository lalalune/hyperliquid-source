#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to evm. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, moves.tsv (moves still to make) and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The rules (R1 to R7) are those of RE-001-node115-ownership-rules. A weak row never changes an owner. The binary is read as data and never run.
The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import bodykeys, features, rules  # noqa: E402,E401
from spec import ALLOY, PROBABLE, SPEC  # noqa: E402


ME = next(iter(SPEC))
TYPES = set(SPEC[ME]['roots'])
FILES = tuple(SPEC[ME]['files'])
KEYS = [  # field or variant names that occur together only for one type of the component
    ('HyperEvm', 'l1_to_evm_native_token_queue disabled_core_writer_actions'), ('HyperEvm', 'small_block_context big_block_context'),
    ('EvmState', 'evm_db block_hashes'), ('BuildBlockContext', 'mempool latest_block'), ('Mempool', 'address_to_txs len'), ('BlockBodyWire', 'transactions ommers withdrawals'),
    ('L1ToEvmErc20Transfer', 'send_to_evm_data system_address'), ('SendToEvmData', 'destination_recipient destination_chain_id gas_limit'),
    ('ReceiptWire', 'tx_type cumulative_gas_used'), ('LtHashes', 'accounts_hash contracts_hash storage_hash'), ('LtHash', 'n_elements n_bytes')]
KEYS = [(t, k.split()) for t, k in KEYS]
FIELDS = set('state2 latest_block2 small_block_context big_block_context is_initialized l1_to_evm_native_token_queue l1_to_evm_erc20_queue l1_transfers_enabled '
             'disabled_core_writer_actions evm_db block_hashes mempool bucket_guard latest_block address_to_txs transactions ommers withdrawals header body hash signature transaction '
             'system_address send_to_evm_data contract destination_recipient destination_chain_id gas_limit nonce data token tx_type success cumulative_gas_used logs receipt tx '
             'accounts_hash contracts_hash storage_hash n_elements n_bytes chainId gasPrice maxFeePerGas maxPriorityFeePerGas maxFeePerBlobGas accessList blobVersionedHashes '
             'authorizationList yParity gas_used bytes to put mrb'.split())
TAGGED = re.compile(r'(?:adjacently|internally) tagged enum (\w+)')
LIMIT = 600
CORE_CRATES = 'foundation/vendored-crates'
PEER = {'transport', 'bridge', 'fees', 'action-wire'}  # another session owns these; no move to or from them without its yes
COLUMNS = 'start end bytes decision rule strength evidence found_by paths users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:10]


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['paths'], r['rule'], r['strength'], r['reason'])
    return out


def key_rows():
    """start -> (type, how, keys) from keys.tsv. The keys are looked for in the body each time (bodykeys.py)."""
    return {int(a, 16): (r['type'], r['how'], r['keys'].split()) for r in read('keys.tsv') for a in r['starts'].split()}


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label). Only the default owner of a function is taken from it, never the evidence."""
        self.b, self.owners, self.hand = b, owners, hand()
        self.rules = rules.run(b, ME)
        self.anchors = rules.anchors(ME)
        self.type_of = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        for a, texts in b.texts.items():
            for t in texts:
                if m := TAGGED.fullmatch(t):
                    self.type_of[a] = self.type_of[a] | {m[1]}
        # A function that passes &dyn Expected holds the vtable whose fourth entry is the expecting function of a visitor.
        self.expects = collections.defaultdict(set)
        for a, t in self.type_of.items():
            if t and b.size[a] < 64:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.expects[u].add(a)
        self.kind, self.heads = {}, {}
        self.keyed = key_rows()
        for a, (t, how, keys) in self.keyed.items():
            if not bodykeys.holds(b, a, how, keys):
                raise SystemExit('%#x: keys.tsv says that %s are %s; the body does not show it' % (a, ' '.join(keys), how))
        # Serializers: they name the component by field names, and hold no derive text (only readers do).
        self.writers = {a for a in b.starts if self.own(a).startswith('uses the names of ')}

    def pieces(self, a):
        """Texts at the .rodata addresses the function refers to (comparisons read a name in pieces) and its names."""
        if a not in self.heads:
            im, out = self.b.image, set()
            for _, _, to, _ in self.b.row[a].refs:
                if to is not None and im.inside('.rodata', to, 48):
                    t = im.read('.rodata', to, 48)
                    if t[:1].isalnum():
                        out.add(t.decode('latin1'))
            self.heads[a] = out
        return self.heads[a]

    def holds(self, a, key):
        names = self.b.names[a]
        if key in names:
            return True
        # Comparisons load a long name in pieces of 16, 8 and 4 bytes: its first piece and one that ends it.
        if key[:8 if len(key) >= 8 else 4] in names and any(len(n) >= 3 and key.endswith(n) for n in names):
            return True
        return len(key) >= 6 and any(t.startswith(key[:16]) for t in self.pieces(a))

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def files(self, a):
        return {x[0] for x in self.b.first_party(a) if not re.match(rules.UTILITY, x[0])}

    def own(self, a):
        """What in the function itself names evm, and nothing else; '' if there is nothing."""
        if a not in self.kind:
            self.kind[a] = self._own(a)
        return self.kind[a]

    def _own(self, a):
        types, files = self.type_of[a], self.files(a)
        if types:
            return 'names ' + ' '.join(sorted(types)) if types <= TYPES else ''
        if files:
            return 'every Location is in ' + ' '.join(sorted(files)) if all(f.startswith(FILES) for f in files) else ''
        if a in self.anchors:
            return 'anchor: ' + self.anchors[a]['what it does'] + ' (' + self.anchors[a]['packet that shows it'] + ')'
        if self.b.size[a] <= 40 and self.b.names[a] and set(self.b.names[a]) <= TYPES:
            return 'newtype code that passes the type name ' + ' '.join(self.b.names[a])
        if a in self.keyed:
            t, how, keys = self.keyed[a]
            return '%s the names of %s: %s' % ({'read': 'compares its input with', 'parts': 'holds'}.get(how, 'writes'), t, ' '.join(keys))
        expected = set().union(*(self.type_of[e] for e in self.expects[a])) if a in self.expects else set()
        if self.b.size[a] > 200 and expected and expected <= TYPES:
            return 'visitor code with the expecting text of ' + ' '.join(sorted(expected))
        for t, keys in KEYS:
            if all(self.holds(a, k) for k in keys):
                return 'uses the names of %s: %s' % (t, ' '.join(keys))
        return ''

    def basis(self, a):
        """Rule and strength of own(a). A set of one-letter names alone, or a type whose owner is only probable, gives a probable row."""
        said = self.own(a)
        if said.startswith('every Location'):
            return 'R5a', 'strong'
        if said.startswith('anchor'):
            return 'R4', 'strong'
        letters = a in self.keyed and all(len(k) == 1 for k in self.keyed[a][2])
        types = self.type_of[a] or ({self.keyed[a][0].split()[0]} if a in self.keyed else {t for t in TYPES if re.search(r'\b%s\b' % t, said)})
        same = a in self.keyed and self.keyed[a][0] in ALLOY  # the names alone do not tell the wire type from the type of alloy
        return 'R1', 'probable' if letters or same or types and types <= PROBABLE else 'strong'

    def core(self, a):
        return a not in self.hand and bool(self.own(a)) or a in self.hand and self.hand[a][0] == ME and self.hand[a][1] == 'any'

    def named(self, a):
        return self.type_of[a] | self.files(a)

    def paths(self, a):
        """evm: every path up the call graph first meets a function that names evm. outside: none does."""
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
        return ('outside' if not ours else 'mixed' if named or roots else ME), named

    def below(self, start):
        """Functions reached from evm whose every user is in evm or in this set, at any depth."""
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
        """The key that a serde serialize_field instance writes for a serializer of evm, its only kind of caller. As in the bridge inventory."""
        up, names = self.users(a), FIELDS & set(self.b.names[a])
        return ' '.join(sorted(names)) if up and names and self.b.size[a] <= 407 and up <= self.writers else ''

    def population(self):
        core = {a for a in self.b.starts if self.core(a) or self.own(a)}
        proved = {a for a, v in self.hand.items() if v[0] == ME}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in self.b.end}
        return core | set(self.rules.why) | self.below(core | proved) | mine | set(self.hand) | set(self.keyed)

    def decide(self, a):
        """-> decision, rule, strength, evidence, paths"""
        where, named = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        ends = {ME: 'every path up the call graph ends in a function that names evm', 'outside': 'no path up the call graph meets evm first',
                'mixed': 'its users are functions of evm and others', 'many': 'used from more than %d functions' % LIMIT}[where]
        if named and where in ('outside', 'mixed'):
            ends += '; named users: ' + ' '.join(sorted(named)[:4])
        if a in self.hand:
            decision, expected, rule, strength, reason = self.hand[a]
            if expected not in ('any', where):
                raise SystemExit('%#x: decisions.tsv says %s, the call graph says %s' % (a, expected, where))
            return decision, rule, strength, reason, where
        if self.core(a):
            return (ME, *self.basis(a), self.own(a), where)
        here = self.named(a)
        library = 'library' if tag or name != ME else 'other:' + CORE_CRATES
        if self.field(a):
            return library, 'R2', 'strong', 'one-key field writer: it writes the key %s and hands the value on; only serializers of evm call it' % self.field(a), where
        if tag:
            return 'library', 'R2', 'weak', '%s code; ' % tag + ends, where
        if name == ME:
            return 'undecided', 'R7', 'weak', 'nothing in the body shows its owner, so it stays as on main; ' + ends + '. A type, key set or Location decides it', where
        if not name:
            return 'undecided', 'R7', 'weak', 'no registered window; ' + ' '.join(sorted(here)[:4]) + '; ' + ends + '. A type, key set or Location decides it', where
        why = self.rules.why.get(a, {})
        if here:
            return 'other:' + name, 'R7', 'weak', 'names ' + ' '.join(sorted(here)[:4]) + '; ' + ends, where
        if where == ME:
            return 'other:' + name, 'R7', 'weak', 'only evm uses it, which is a lead and no proof; it names no type, file or field of evm', where
        return 'other:' + name, 'R7', 'weak', 'names no type, file or field of evm' + ('; it only passes the name ' + why['type-name'] if 'type-name' in why else '') + '; ' + ends, where

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, rule, strength, evidence, where = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, strength, re.sub(r'\s+', ' ', evidence), ' '.join(sorted(self.rules.why.get(a, ()))) or
                         ('registry' if self.owners.get(a, ('',))[0].startswith(ME) else 'call graph'), where,
                         ' '.join('%#x' % x for x in up[:4]) + (' and %d more' % (len(up) - 4) if len(up) > 4 else '')])
        return rows


def registry():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    # Only code windows are read here, so the registry of data windows and its evidence files stay out of it.
    load, data = byte_progress.load_registry, 'research/data-windows.json'
    byte_progress.load_registry = lambda root, path: {'evidence_sha256': {}, 'targets': {}} if str(path) == data else load(root, path)
    out = {}
    doc = byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)
    byte_progress.load_registry = load
    for w in doc['windows'] + doc.get('extent_mismatches', []):
        if w.get('target') == 'node115':
            state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'other-extent' if w.get('comparison_mode') == 'extent-mismatch' else 'unmatched'
            fields = (w['relocations'], w['raw_difference_offsets']) if state in ('relocation-qualified', 'unmatched') and w.get('relocations') else None
            out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:150], state, w['end'], fields, w['id'])
    return out


def counted(r):
    """In the list: shown to be evm, or registered there without anything that shows an owner (weak.tsv)."""
    return r['decision'] == ME or r['decision'] == 'undecided' and r['owner_on_main'] == ME


def waits(r, new):
    """The change needs the yes of the session that owns the other side."""
    return bool({r['owner_on_main'].split('/')[0], new.split('/')[0]} & PEER)


def mine_now(r):
    return r['owner_on_main'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if mine_now(r)]
    left = [r for r in mine if not counted(r)]
    new = [r for r in count if not mine_now(r)]
    states = collections.Counter(r['compare_state'] for r in count)
    part = lambda x: {'functions': len(x), 'bytes': size(x)}  # noqa: E731
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count) | {'states': dict(sorted(states.items())), 'strength': {k: part([r for r in count if r['strength'] == k]) for k in ('strong', 'probable', 'weak')},
                                    'undecided_among_them': [r['start'] for r in count if r['decision'] == 'undecided']},
            'registered_under_evm': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_under_evm_with_a_library_tag_not_counted': [r['start'] for r in rows if r['owner_on_main'].startswith(ME + '/') and not counted(r)],
            'registered_under_evm_not_owned': part(left) | {'decisions': group(left, 'decision'), 'needs_the_other_session': part([r for r in left if waits(r, r['decision'].removeprefix('other:'))])},
            'owned_but_registered_elsewhere': part(new) | {'owners': group(new, 'owner_on_main'), 'needs_the_other_session': part([r for r in new if waits(r, ME)])},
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
    """Owner changes that a strong or probable row asks for. `now`: may be moved; `peer`: needs the yes of the session that owns the other side."""
    out = []
    for r in rows:
        if not r['owner_on_main'] or counted(r) == mine_now(r) or r['owner_on_main'].startswith(ME + '/') and not counted(r):
            continue
        assert r['strength'] in ('strong', 'probable'), r['start']
        to = ME if counted(r) else r['decision'].removeprefix('other:')
        out.append([r['start'], r['bytes'], r['owner_on_main'], to, 'peer' if waits(r, to) else 'now', r['rule'], r['strength'], r['evidence']])
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'scope', 'rule', 'strength', 'evidence'], out)


def weak(rows):
    """Counted functions whose owner nothing in the body shows. They stay as on main and prove nothing."""
    return pick([r for r in rows if counted(r) and r['strength'] == 'weak'], ['start', 'bytes', 'owner_on_main', 'rule', 'evidence'])


def differences(rows):
    """effects.tsv of the ownership rules against this table: every function that either side gives to evm and the other does not."""
    ruled = {}
    with (ROOT / 'research/work-items/RE-001-node115-ownership-rules/effects.tsv').open() as f:
        for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            ruled[int(r['address'], 16)] = r['owner_under_rules']
    here = {int(r['start'], 16) for r in rows if counted(r)} & set(ruled)  # effects.tsv was made for five other components and lists only what they touch
    there = {a for a, o in ruled.items() if o == ME}
    return {'%#x' % a for a in here - there}, {'%#x' % a for a in there - here}


LISTS = [  # landed function lists of other components: name, table, column and value of a counted row ('' = every row counts)
    ('action-wire', 'RE-010-node115-action-wire-binary-inventory/action-wire.tsv', 'counted', 'yes'), ('fees', 'RE-004-node115-fees-binary-inventory/fees.tsv', 'counted', 'yes'),
    ('bridge', 'RE-011-i3917-bridge-identity-closure/functions.tsv', '', ''), ('transport', 'RE-012-i3911-transport-binary-inventory/transport.tsv', 'counted', 'yes')] + [
    (n, 'RE-%s-binary-inventory/unwind.tsv' % p, '', '') for n, p in (
        ('vaults', '001-node115-vaults'), ('staking', '001-node115-staking'), ('assets', '001-node115-assets'), ('foundation', '001-node115-foundation'), ('l1-shared', '001-node115-l1-shared'),
        ('action-dispatch', '010-node115-action-dispatch'), ('node-runtime', '012-node115-node-runtime'), ('abci', '009-node115-abci'), ('exchange', '010-node115-exchange'),
        ('consensus', '008-node115-consensus'), ('evm-rpc', '011-node115-evm-rpc'), ('info-api', '001-node115-info-api'), ('orderbook', '006-node115-orderbook'))]


def contested(rows):
    """Counted functions that the list of another component counts too, with the answer of both."""
    mine, out = {int(r['start'], 16): r for r in rows if counted(r)}, []
    for name, path, column, value in LISTS:
        with (ROOT / 'research/work-items' / path).open() as f:
            for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
                a = int(r['start'] if 'start' in r else r['address'], 16)
                if a in mine and (not column or r[column] == value):
                    m = mine[a]
                    out.append((a, ['%#x' % a, m['bytes'], m['owner_on_main'], m['rule'], m['strength'], name, m['evidence']]))
    return text('start bytes owner_on_main rule strength also_counted_by evidence_here'.split(), [r for _, r in sorted(out)])


def users_without_window(b, d, rows, registered):
    """Functions without a registered window that call or take the address of an owned one; the table must decide each."""
    mine = {int(r['start'], 16) for r in rows if counted(r)}
    out = [a for a in b.starts if a not in registered and a not in mine and (b.callees[a] | b.takes[a]) & mine]
    assert set(out) <= {int(r['start'], 16) for r in rows}, 'an undecided user without a window'
    return ['%#x' % a for a in out]


def write(reg=None):
    reg = reg or registry()
    b = features.Binary()
    d = Decider(b, {a: v[:2] for a, v in reg.items()})
    rows = []
    for r in d.table():
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[2] == 'other-extent' or o[3] in (None, int(r[1], 16)), 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows))
    (HERE / 'moves.tsv').write_text(moves(rows))
    (HERE / 'weak.tsv').write_text(weak(rows))
    (HERE / 'contested.tsv').write_text(contested(rows))
    summary = summarize(rows) | {'users_of_owned_functions_without_a_window': users_without_window(b, d, rows, reg)}
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    print(json.dumps(summary, indent=2, sort_keys=True))
    for name, found in zip(('counted here, not there', 'counted there, not here'), differences(rows)):
        print(name, len(found), ' '.join(sorted(found)))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
