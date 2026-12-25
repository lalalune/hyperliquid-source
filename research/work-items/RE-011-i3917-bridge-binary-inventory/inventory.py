#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to the bridge. See README.md.

  inventory.py --write    inventory.tsv, open.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The binary is read as data and never run. The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, copy, csv, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import features, rules  # noqa: E402,E401
features.scan.CACHE = ROOT / 'work/bridge-inventory-cache/scan.pkl'

TYPES = {'Bridge2', 'BridgeEpoch', 'BridgeValidator', 'BridgeValidatorSet', 'DepositVoteStats', 'DestinationAndUsd', 'EthEventId', 'EventType',
         'FinishedDeposit', 'UserAndUsd', 'UsdcRouting', 'UserAndNonce'}
TRACKER = {'RawSignatureTracker', 'UniqueKeyState', 'ValueState'}  # generic vote state: looked through on the way up
GENERIC = {'L1Map', 'QuorumStatus'} | TRACKER
FILES = ('l1/src/bridge2.rs', 'l1/src/bridge_request.rs')
TRACKER_FILE = 'l1/src/raw_signature_tracker.rs'
HANDLERS = {0x44d6400, 0x44d6680, 0x44d69f0, 0x44d7210, 0x44d7860}  # act on Bridge2; proved by the packets in their registry rows
WRITERS = {0x291e600, 0x291ea40, 0x44d2370, 0x44d27a0, 0x5afb950, 0x5afb5a0}  # Serialize of Bridge2
FIELDS = set('eth_id_to_deposit_votes finished_deposits_data dvp dvpd dvs lfd withdrawal_signatures withdrawal_finalized_votes finished_withdrawal_to_time '
             'validator_set_signatures validator_set_finalized_votes bal last_pruned_deposit_block_number oaw r'.split())
STEP, TWINS = 0x2922b10, {0x5afedf0: 0x54a9c70, 0x5aff7c0: 0x54b66b0}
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
        self.rules = rules.run(b, 'bridge')
        self.not_ours = {a for a, v in self.hand.items() if v[1] == 'any' and v[0] in ('other:evm',)}

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def types(self, a):
        return {t.split('::')[0] for t in self.b.types[a]}

    def files(self, a):
        return {x[0] for x in self.b.first_party(a) if not re.match(rules.UTILITY, x[0])}

    def core(self, a):
        """The function itself names the bridge and nothing else."""
        if a in self.not_ours:
            return False
        types, files = self.types(a), self.files(a)
        if types & TYPES:
            return types <= TYPES
        if files:
            return files <= set(FILES)
        return a in HANDLERS or a == STEP or bool({'anchor', 'name'} & set(self.rules.why.get(a, ())))

    def tracker(self, a):
        types, files = self.types(a), self.files(a)
        return bool(types or files) and types <= TRACKER and files <= {TRACKER_FILE}

    def paths(self, a):
        """bridge: every path up the call graph first meets a function that names the bridge. outside: none does."""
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
                elif (self.types(c) or self.files(c)) and not self.tracker(c):
                    named |= self.types(c) | self.files(c)
                else:
                    queue.append(c)
        if len(seen) >= LIMIT:
            return 'many', ours, named, roots
        return ('outside' if not ours else 'mixed' if named or roots else 'bridge'), ours, named, roots

    def below(self, start):
        """Functions reached from the bridge whose every user is in the bridge or in this set, at any depth."""
        b = self.b
        held = collections.defaultdict(set)
        for f, us in b.slot_users.items():
            for u in us:
                held[u].add(f)
        seen, queue = set(start), list(start)
        while queue:
            x = queue.pop()
            for c in b.callees.get(x, set()) | b.takes.get(x, set()) | held[x]:
                if c not in seen and not ((self.types(c) or self.files(c)) and not self.tracker(c)):
                    seen.add(c)
                    queue.append(c)
        found = seen - set(start)
        while True:
            bad = {a for a in found if not self.users(a) or self.users(a) - found - set(start)}
            if not bad:
                return found
            found -= bad

    def population(self):
        core = {a for a in self.b.starts if self.core(a)}
        proved = {a for a, v in self.hand.items() if v[0] == 'bridge'}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == 'bridge' and a in self.b.end}
        return core | set(self.rules.why) | self.below(core | proved) | mine | set(self.hand)

    def field(self, a):
        up = self.users(a)
        names = FIELDS & set(self.b.names[a])
        return ' '.join(sorted(names)) if up and up <= WRITERS and names and self.b.size[a] <= 407 else ''

    def decide(self, a):
        """-> decision, evidence, paths"""
        where, ours, named, roots = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        types, files = self.types(a), self.files(a)
        ends = {'bridge': 'every path up the call graph ends in a bridge function', 'outside': 'no path up the call graph meets the bridge first',
                'mixed': 'its users are bridge functions and others', 'many': 'used from more than %d functions' % LIMIT}[where]
        if named and where in ('outside', 'mixed'):
            ends += '; named users: ' + ' '.join(sorted(named)[:4])
        if a in self.hand:
            decision, expected, reason = self.hand[a]
            if expected not in ('any', where):
                raise SystemExit('%#x: decisions.tsv says %s, the call graph says %s' % (a, expected, where))
            return decision, reason, where
        if types & TYPES and types <= TYPES:
            return 'bridge', 'names ' + ' '.join(sorted(types)), where
        if self.core(a) and files:
            return 'bridge', 'every Location is in ' + ' '.join(sorted(files)), where
        if a in HANDLERS:
            return 'bridge', 'handler that acts on Bridge2, shown by its registered packet', where
        if self.field(a):
            return 'bridge', 'writes the Bridge2 field %s; only Bridge2 writers call it' % self.field(a), where
        if self.core(a):
            found = self.rules.why[a]
            return 'bridge', 'anchor: ' + found['anchor'] if 'anchor' in found else 'uses a name only the bridge has: ' + found['name'], where
        if tag:
            return 'library', '%s code; ' % tag + ends, where
        if name == 'bridge':
            if where in ('bridge', 'mixed', 'many'):
                return 'bridge', ends + ('' if where == 'bridge' else '; generic code, so the owner on main stays'), where
            return 'undecided', ends, where
        if not name:
            return 'undecided', 'no registered window; ' + ends, where
        if types or files:
            return 'other:' + name, 'names ' + ' '.join(sorted(types | files)[:4]) + '; ' + ends, where
        if where == 'bridge' and not self.generic(a):
            return 'undecided', ends + ', but nothing in it names the bridge and it is not known generic code', where
        found = self.rules.why.get(a, {})
        if 'type-name' in found:
            return 'other:' + name, 'container code of its owner over ' + found['type-name'] + '; ' + ends, where
        return 'other:' + name, ('generic code of its owner; ' if where == 'bridge' else 'names no bridge type, file or field; ') + ends, where

    def generic(self, a):
        """Maps, votes and rows of base/ and raw_signature_tracker.rs, by the label of the landed window."""
        return bool(re.search(r'L1Map|SmallMap|small_map|L1 map|l1map|l1_map|64-entry|QuorumStatus|Rows|from_unique_rows|foundation-map|fp-map|'
                              r'foundation-json-usd-rows|foundation entry|map reader with uninhabited|UniqueKeyState|ValueState|VoteTracker|'
                              r'fp-consensus-b31|[Vv]otes|signature tracker|SignatureTracker|Signature tracker', self.owners[a][1]))

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, evidence, where = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, re.sub(r'\s+', ' ', evidence), ' '.join(sorted(self.rules.why.get(a, ()))) or
                         ('registry' if self.owners.get(a, ('',))[0].startswith('bridge') else 'call graph'), where,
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
    return r['decision'] == 'bridge' or r['decision'] == 'undecided' and r['owner_on_main'] == 'bridge'


def summarize(rows):
    count = [r for r in rows if counted(r)]
    states = collections.Counter(r['compare_state'] for r in count)
    mine = [r for r in rows if r['owner_on_main'] == 'bridge']
    left = [r for r in mine if not counted(r)]
    new = [r for r in count if r['owner_on_main'] != 'bridge']
    size = lambda x: sum(int(r['bytes']) for r in x)  # noqa: E731
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': dict(sorted(collections.Counter(r['decision'] for r in rows).items())),
            'total_function_windows': len(count), 'total_bytes': size(count), 'raw_equal_bodies': states['raw-equal'],
            'normalized_only_bodies': states['relocation-qualified'], 'without_window_or_match': states['none'] + states['unmatched'],
            'counted_undecided': sum(r['decision'] == 'undecided' for r in count),
            'registered_under_bridge': {'functions': len(mine), 'bytes': size(mine)},
            'registered_under_bridge_not_counted': {'functions': len(left), 'bytes': size(left), 'states': dict(sorted(collections.Counter(r['compare_state'] for r in left).items()))},
            'counted_but_registered_elsewhere': {'functions': len(new), 'bytes': size(new), 'owners': dict(sorted(collections.Counter(r['owner_on_main'] or 'none' for r in new).items()))}}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def still_open(rows):
    left = [r for r in rows if counted(r) and r['compare_state'] != 'raw-equal']
    left.sort(key=lambda r: (-int(r['bytes']), int(r['start'], 16)))
    return text(['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'decision'], [[r[k] for k in ('start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'decision')] for r in left])


def without_owner(b, rows, registered):
    mine = {int(r['start'], 16) for r in rows if counted(r)}
    return ['%#x' % a for a in b.starts if a not in registered and a not in mine and (b.callees[a] | b.takes[a]) & mine]


def write(b):
    reg = registry()
    d = Decider(b, {a: v[:2] for a, v in reg.items()})
    rows = []
    for r in d.table():
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[3] in (None, int(r[1], 16)), 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    (HERE / 'open.tsv').write_text(still_open(rows))
    summary = summarize(rows) | {'users_without_a_registered_window': without_owner(b, rows, reg)}
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write(features.Binary())
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
