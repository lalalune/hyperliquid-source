#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to staking. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, moves.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The binary is read as data and never run. The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features, rules  # noqa: E402,E401
from spec import SPEC  # noqa: E402


ME = next(iter(SPEC))
TYPES = set(SPEC[ME]['roots'])
FILES = tuple(SPEC[ME]['files'])
KEYS = [  # field or variant names that occur together only for one type of the component
    ('CStaking', 'signer_to_last_manual_unjail_time'), ('CValidatorProfile', 'node_ip description commission_bps delegations_disabled'),
    ('CValidatorState', 'register_time last_signer_change_time'), ('CValidatorStakes', 'max_n_validators validator_to_stake'), ('Delegations', 'user_to_delegations validator_to_state'),
    ('EpochDelegation', 'lazy_min lazy_epoch_round'), ('EpochState', 'start_time validator_states'), ('EpochTracker', 'epoch_values n_keep current_round'), ('EpochValues', 'initial_round round_to_val'),
    ('L1VoteStakes', 'vas qsf'), ('PendingWithdrawals', 'queue user_to_total_withdrawal'), ('ActionTracker', 'eti vtr qre sta'), ('Proposal', 'title votes proposer'),
    ('RetiredSigner', 'validator last_epoch_round'), ('Staking', 'epoch_states active_epoch'), ('StakingLink', 'TradingUser StakingUser'), ('StakingLink', 'staking_user trading_user'),
    ('StakingLinkTracker', 'user_to_staking_link2'), ('ValidatorL1VoteTracker', 'active prune_bucket_guard'), ('ValidatorState', 'total_delegated delegator_to_epoch_delegation'),
    ('ValidatorState', 'delegations cold_user hot_user'), ('Vote', 'choice weight'),
    ('VoteChoice', 'yes no abstain'), ('ProposalCategory', 'accelerated constitutional')]
KEYS = [(t, k.split()) for t, k in KEYS]
FIELDS = set('stakes allowed_validators allow_all_validators broadcasters validator_to_profile delegations proposals stakes_decay_bucket_guard jailed_signers jvt jail_until '
             'signer_to_last_manual_unjail_time retired_signers native_token_reserve stage_reward_bucket_guard validator_to_staged_rewards distribute_reward_bucket_guard user_states '
             'pending_withdrawals self_delegation_requirement disabled_validators disabled_node_ips validator_to_state lsc gms vms '  # CStaking, in the order of its serializers
             'user_to_delegations delegator_to_epoch_delegation total_delegated epoch_values validator_states epoch_states cur_epoch_state validator_to_stake queue user_to_total_withdrawal '
             'votes vas qsf eti vtr qre sta at2 user_to_staking_link2 signer node_ip delegations_disabled commission_bps'.split())
WORDS = FIELDS | {k for _, keys in KEYS for k in keys} | set('start_time title description end votes proposer quorum category name validator register_time last_signer_change_time '
                                                            'delegations_blocked t w c m e active_epoch cur_epoch epoch_duration_seconds max_n_validators hv active hc at2'.split())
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
        self.kind, self.heads, self.byte_names = {}, {}, {}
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

    def compared(self, a):
        """Names that a field reader compares byte by byte: cmp byte ptr [reg + n], character, for n = 0, 1, 2 and so on."""
        if a not in self.byte_names:
            import capstone
            from capstone import x86 as X
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.detail = True
            now, out = '', set()
            for i in md.disasm(self.b.image.read('.text', a, self.b.size[a]), a):
                if i.id == X.X86_INS_CMP and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM:
                    at, c = i.operands[0].mem.disp, i.operands[1].imm & 0xff
                    if 0 <= at <= len(now) and 32 < c < 127:
                        if at < len(now):
                            out.add(now)
                        now = now[:at] + chr(c)
            self.byte_names[a] = {n for n in out | {now} if n}
        return self.byte_names[a]

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def files(self, a):
        return {x[0] for x in self.b.first_party(a) if not re.match(rules.UTILITY, x[0])}

    def own(self, a):
        """What in the function itself names staking, and nothing else; '' if there is nothing."""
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
        expected = set().union(*(self.type_of[e] for e in self.expects[a])) if a in self.expects else set()
        if self.b.size[a] > 200 and expected and expected <= TYPES:
            return 'visitor code with the expecting text of ' + ' '.join(sorted(expected))
        for t, keys in KEYS:
            if all(self.holds(a, k) for k in keys):
                return 'uses the names of %s: %s' % (t, ' '.join(keys))
        return ''

    def core(self, a):
        return a not in self.hand and bool(self.own(a)) or a in self.hand and self.hand[a][0] == ME and self.hand[a][1] == 'any'

    def named(self, a):
        return self.type_of[a] | self.files(a)

    def paths(self, a):
        """staking: every path up the call graph first meets a function that names staking. outside: none does."""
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
        """Functions reached from staking whose every user is in staking or in this set, at any depth."""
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
        """The key that a serde serialize_field instance writes for a serializer of staking, its only kind of caller. As in the bridge inventory."""
        up, names = self.users(a), FIELDS & set(self.b.names[a])
        return ' '.join(sorted(names)) if up and names and self.b.size[a] <= 407 and up <= self.writers else ''

    def population(self):
        core = {a for a in self.b.starts if self.core(a) or self.own(a)}
        proved = {a for a, v in self.hand.items() if v[0] == ME}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in self.b.end}
        return core | set(self.rules.why) | self.below(core | proved) | mine | set(self.hand)

    def decide(self, a):
        """-> decision, evidence, paths"""
        where, named = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        ends = {ME: 'every path up the call graph ends in a function that names staking', 'outside': 'no path up the call graph meets staking first',
                'mixed': 'its users are functions of staking and others', 'many': 'used from more than %d functions' % LIMIT}[where]
        if named and where in ('outside', 'mixed'):
            ends += '; named users: ' + ' '.join(sorted(named)[:4])
        if a in self.hand:
            decision, expected, reason = self.hand[a]
            if expected not in ('any', where):
                raise SystemExit('%#x: decisions.tsv says %s, the call graph says %s' % (a, expected, where))
            return decision, reason, where
        if self.core(a):
            return ME, self.own(a), where
        here = self.named(a)
        if self.field(a):
            return ME, 'serialize_field with the key %s written into it; only serializers of staking call it' % self.field(a), where
        if tag:
            return 'library', '%s code; ' % tag + ends, where
        if name == ME:
            if where == ME and not here:
                words = {w for w in self.compared(a) if w in WORDS}
                return ME, ('compares its input byte by byte with ' + ' '.join(sorted(words)) + '; ' if len(words) > 1 else '') + ends, where
            return 'undecided', ends, where
        if not name:
            return 'undecided', 'no registered window; ' + ' '.join(sorted(here)[:4]) + '; ' + ends, where
        why = self.rules.why.get(a, {})
        if here:
            return 'other:' + name, 'names ' + ' '.join(sorted(here)[:4]) + '; ' + ends, where
        if where == ME:
            return 'other:' + name, 'generic code of its owner that only staking uses; it names no type, file or field of staking', where
        return 'other:' + name, 'names no type, file or field of staking' + ('; it only passes the name ' + why['type-name'] if 'type-name' in why else '') + '; ' + ends, where

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, evidence, where = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, re.sub(r'\s+', ' ', evidence), ' '.join(sorted(self.rules.why.get(a, ()))) or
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
    for w in byte_progress.load_coverage(str(ROOT), 'research/byte-windows.json', components)['windows']:
        if w.get('target') == 'node115':
            state = 'raw-equal' if w['raw_equal'] else 'relocation-qualified' if w['relocation_qualified'] else 'unmatched'
            out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:150], state, w['end'])
    return out


def counted(r):
    return r['decision'] == ME or r['decision'] == 'undecided' and r['owner_on_main'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'].split('/')[0] == ME]
    left = [r for r in mine if not counted(r)]
    new = [r for r in count if r['owner_on_main'].split('/')[0] != ME]
    states = collections.Counter(r['compare_state'] for r in count)
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': {'functions': len(count), 'bytes': size(count), 'states': dict(sorted(states.items())), 'undecided_among_them': [r['start'] for r in count if r['decision'] == 'undecided']},
            'registered_under_staking': {'functions': len(mine), 'bytes': size(mine), 'states': group(mine, 'compare_state')},
            'registered_under_staking_not_owned': {'functions': len(left), 'bytes': size(left), 'decisions': group(left, 'decision')},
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
        mine = r['owner_on_main'].split('/')[0] == ME
        if counted(r) != mine or counted(r) and '/' in r['owner_on_main']:
            to = ME if counted(r) else r['decision'].removeprefix('other:')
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
