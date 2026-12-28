#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to consensus. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, moves.tsv (moves still to make) and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The rules (R1 to R7) are those of RE-001-node115-ownership-rules. A weak row never changes an owner. The binary is read as data and never run.
The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, csv, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import bodykeys, features, rules  # noqa: E402,E401
from spec import OTHERS, PROBABLE, SPEC  # noqa: E402


ME = next(iter(SPEC))
TYPES = set(SPEC[ME]['roots'])
FILES = tuple(SPEC[ME]['files'])
KEYS = [  # field or variant names that occur together only for one type of the component
    ('Qc', 'certified_parent_round committed_round block_hash signatures'), ('VotePayload', 'hardfork certified_parent_round committed_round block_hash'),
    ('Tc', 'high_qc signatures round'), ('ConsensusError', 'QcNoQuorum TcNoQuorum'), ('ConsensusError', 'expected_ip known_block'), ('MsgConcise', 'MsgConcise HeartbeatAck'),
    ('OutMsgConcise', 'OutMsgConcise ClientBlock'), ('MsgKind', 'RpcFailed HeartbeatAck'), ('ConsensusCounter', 'CommittedBlocks RpcRequestsSent'),
    ('ConsensusEvent', 'EmptyBlockTimer TriggerTimeout'), ('HotStuffPhase', 'CertifiedTwoChain CommitBlock'), ('BlockRegistration', 'NotNew Equivocation'),
    ('ConsensusStatus', 'home_validator last_commit_round qc_round'), ('RoundStatus', 'last_vote_round last_commit_round qc_round'), ('RoundJail', 'round_to_jailed_validators'),
    ('TimeoutPayload', 'high_qc_round hardfork'), ('TimeoutRounds', 'validator_to_attested_round high_qc_round'), ('RoundAdvance', 'prev_round reason'), ('BlockSummary', 'proof_len txs_len'),
    ('LogBlock', 'proposer round tx_hashes time qc tc'), ('LogEvent', 'external_tx rpc_failed'), ('RoundAdvanceReason', 'next_proposer suspect'),
    ('EpochStakes', 'stakes jailed_validators'), ('Stakes', 'validator_to_stake hard_validators'), ('RpcRequest', 'until_block_hash after_round'),
    ('HeartbeatSnapshot', 'validator_to_last_heard_round'), ('Heartbeat', 'random_id horizon_status'), ('HeartbeatAck', 'heartbeat_validator random_id'),
    ('HorizonStatus', 'horizon_margin n_queries_beyond_horizon'), ('CommitProof', 'CommitProof grandchild_qc'), ('HeartbeatJailingConfig', 'dry_run latency_ema_jail_threshold'),
    ('BlockWeight', 'n_bytes weight'), ('Proof', 'signed_block commit_proof'), ('Certificate', 'higher_qc'), ('Round latency', 'time round latency')]
KEYS = [(t, k.split()) for t, k in KEYS]
FIELDS = set('qc tc high_qc signatures signers certified_parent_round committed_round block_hash hard_validators validator_to_stake jailed_validators'.split())
TAGGED = re.compile(r'(?:adjacently|internally) tagged enum (\w+)')
LIMIT = 600
CORE_CRATES = 'foundation/vendored-crates'
PEER = {'transport', 'bridge', 'fees', 'action-wire'}  # another session owns these; no move to or from them without its yes
COLUMNS = 'start end bytes decision rule strength evidence found_by paths users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:10]


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def ruled():
    """start -> row of effects.tsv, the shared answers of RE-001-node115-ownership-rules, without the weak ones (they never decide)."""
    with (ROOT / 'research/work-items/RE-001-node115-ownership-rules/effects.tsv').open() as f:
        return {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if r['strength'] != 'weak'}


def travelling():
    with (ROOT / 'research/work-items/RE-001-node115-ownership-rules/travelling-lines.tsv').open() as f:
        return {(r['file'], int(r['line'])) for r in csv.DictReader(f, delimiter='\t')}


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
        self.effects, self.away = ruled(), travelling()
        # A file travels here if a function holds a line of it beside a line of another component that stays at home (R5a, strong or probable).
        self.mixed = set()
        for a in b.starts:
            home = self.files(a)
            if any(f.startswith(FILES) for f in home) and not all(f.startswith(FILES) for f in home):
                self.mixed |= {x[0] for x in b.first_party(a)}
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
        return {x[0] for x in self.b.first_party(a) if not re.match(rules.UTILITY, x[0]) and x[:2] not in self.away}

    def own(self, a):
        """What in the function itself names consensus, and nothing else; '' if there is nothing."""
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
            return '%s the names of %s: %s' % ('compares its input with' if how in ('read', 'parts') else 'writes', t, ' '.join(keys))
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
            return 'R5a', 'probable' if {x[0] for x in self.b.first_party(a)} & self.mixed else 'strong'
        if said.startswith('anchor'):
            return 'R4', 'strong'
        letters = a in self.keyed and all(len(k) == 1 for k in self.keyed[a][2])
        types = self.type_of[a] or ({self.keyed[a][0].split()[0]} if a in self.keyed else {t for t in TYPES if re.search(r'\b%s\b' % t, said)})
        return 'R1', 'probable' if letters or types and types <= PROBABLE else 'strong'

    def core(self, a):
        return a not in self.hand and bool(self.own(a)) or a in self.hand and self.hand[a][0] == ME and self.hand[a][1] == 'any'

    def named(self, a):
        return self.type_of[a] | self.files(a)

    def paths(self, a):
        """consensus: every path up the call graph first meets a function that names consensus. outside: none does."""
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
        """Functions reached from consensus whose every user is in consensus or in this set, at any depth."""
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
        """The key that a serde serialize_field instance writes for a serializer of consensus, its only kind of caller. As in the bridge inventory."""
        up, names = self.users(a), FIELDS & set(self.b.names[a])
        return ' '.join(sorted(names)) if up and names and self.b.size[a] <= 407 and up <= self.writers else ''

    def population(self):
        core = {a for a in self.b.starts if self.core(a) or self.own(a)}
        proved = {a for a, v in self.hand.items() if v[0] == ME}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in self.b.end}
        return core | set(self.rules.why) | self.below(core | proved) | mine | set(self.hand) | set(self.keyed) | {a for a, r in self.effects.items() if r['owner_under_rules'] == ME} | {int(r['start'], 16) for r in read('earlier.tsv')}

    def decide(self, a):
        """-> decision, rule, strength, evidence, paths"""
        where, named = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        ends = {ME: 'every path up the call graph ends in a function that names consensus', 'outside': 'no path up the call graph meets consensus first',
                'mixed': 'its users are functions of consensus and others', 'many': 'used from more than %d functions' % LIMIT}[where]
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
        foreign = self.type_of[a] & set(OTHERS)
        if foreign and name == ME and self.type_of[a] <= set(OTHERS):
            to, strength, step = OTHERS[min(foreign)]
            return 'other:' + to, 'R1', strength, 'derive text names %s (%s)' % (' '.join(sorted(foreign)), step), where
        said = self.effects.get(a)
        if said and (name == ME or said['owner_under_rules'] == ME):
            body = self.b.image.read('.text', a, self.b.size[a])
            if hashlib.sha256(body).hexdigest()[:12] != said['body']:
                raise SystemExit('%#x: effects.tsv decided another body' % a)
            to = said['owner_under_rules']
            return ME if to == ME else 'library' if to.split('/')[0] == name and tag else 'other:' + to, said['rule'], said['strength'], 'effects.tsv: ' + said['evidence'], where
        library = 'library' if tag or name != ME else 'other:' + CORE_CRATES
        if self.field(a):
            return library, 'R2', 'strong', 'one-key field writer: it writes the key %s and hands the value on; only serializers of consensus call it' % self.field(a), where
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
            return 'other:' + name, 'R7', 'weak', 'only consensus uses it, which is a lead and no proof; it names no type, file or field of consensus', where
        return 'other:' + name, 'R7', 'weak', 'names no type, file or field of consensus' + ('; it only passes the name ' + why['type-name'] if 'type-name' in why else '') + '; ' + ends, where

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
    components = json.loads((ROOT / 'research/components.json').read_text(encoding="utf-8"))['components']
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
    """In the list: shown to be consensus, or registered there without anything that shows an owner (weak.tsv)."""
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
            'registered_under_consensus': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_under_consensus_with_a_library_tag_not_counted': [r['start'] for r in rows if r['owner_on_main'].startswith(ME + '/') and not counted(r)],
            'registered_under_consensus_not_owned': part(left) | {'decisions': group(left, 'decision'), 'needs_the_other_session': part([r for r in left if waits(r, r['decision'].removeprefix('other:'))])},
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
    """effects.tsv of the ownership rules against this table: every function with a strong or probable answer there that only one side gives to consensus."""
    said = ruled()
    here = {int(r['start'], 16) for r in rows if counted(r)}
    there = {a for a, r in said.items() if r['owner_under_rules'] == ME}
    return {'%#x' % a for a in (here & set(said)) - there}, {'%#x' % a for a in there - here}


def users_without_window(b, d, rows, registered):
    """Functions without a registered window that call or take the address of an owned one; the table must decide each."""
    mine = {int(r['start'], 16) for r in rows if counted(r)}
    out = [a for a in b.starts if a not in registered and a not in mine and (b.callees[a] | b.takes[a]) & mine]
    new = set(out) - {int(r['start'], 16) for r in rows}
    if new:
        with (HERE / 'earlier.tsv').open('a') as f:
            f.writelines('%#x\t%d\tuser-without-window\n' % (a, b.size[a]) for a in sorted(new))
        raise SystemExit('%d users without a window added to earlier.tsv; run again' % len(new))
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
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows), encoding="utf-8")
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows), encoding="utf-8")
    (HERE / 'moves.tsv').write_text(moves(rows), encoding="utf-8")
    (HERE / 'weak.tsv').write_text(weak(rows), encoding="utf-8")
    summary = summarize(rows) | {'users_of_owned_functions_without_a_window': users_without_window(b, d, rows, reg)}
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding="utf-8")
    print(json.dumps(summary, indent=2))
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
