#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to evm-rpc. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, moves.tsv and summary.json; owner and compare state come from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

R1 to R7 are the rules of RE-001-node115-ownership-rules. N and C are explained in README.md. New code, MIT.
"""
import collections, csv, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import light  # noqa: E402

ME = 'evm-rpc'
TYPES = {'ParamsObject', 'JsonRpcError', 'JsonRpcResult', 'JsonRpcResponse', 'EvmRpcConfig'}
# Names that only the JSON-RPC interface and its limiter file have. `eth_` names are the RPC methods.
METHOD = re.compile(r'eth_[a-zA-Z]+')
NAMES = {'net_version', 'web3_clientVersion', 'evm_rpc_config', 'expensive_call_time_limit', 'get_logs_time_limit', 'max_concurrent_expensive_calls', 'max_concurrent_get_logs_calls',
         'evm_rpc_expensive_call_permit', 'system_txs_by_block'}
# The functions that pass every method name to jsonrpsee together with its closure.
REGISTRARS = (0x2a05f60, 0x17512c0, 0x2e375a0)
SIDE = re.compile(r'(?:base/|global_constants/|net_utils/|db/src/|l1/src/qtys/|l1/src/asset/)')
WITHOUT_WINDOW = (0x2a07040, 0x2a098b0)  # found by rule C; without a window and without a name of their own
COLUMNS = 'start end bytes decision rule strength evidence users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:8]
ITEMS = ROOT / 'research/work-items'


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def table(path):
    with (ITEMS / path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label); used only for the library tag and for rows that nothing in the binary decides."""
        self.b, self.owners = b, owners
        self.travel = {(r['file'], int(r['line'])) for r in table('RE-001-node115-ownership-rules/travelling-lines.tsv')}
        self.ruled = {int(r['address'], 16): r for r in table('RE-001-node115-ownership-rules/effects.tsv')}

    def lines(self, a):
        return sorted({'%s:%d' % x for x in self.b.first_party(a) if x not in self.travel and not SIDE.match(x[0])})

    def registered(self, a):
        """The registration functions, if every path up ends in one of them within a few functions that name nothing."""
        if not self.b.users(a, 's'):
            return []
        seen, queue, ends = {a}, [a], set()
        while queue:
            up = self.b.users(queue.pop())
            if not up or len(seen) > 6:
                return []
            for u in up - seen:
                if u in REGISTRARS:
                    ends.add(u)
                elif self.b.names(u) or self.b.types(u) or self.b.first_party(u):
                    return []
                else:
                    seen.add(u)
                    queue.append(u)
        return sorted(ends)

    def closure(self, a):
        """The chain origin, helper, shim, body: each function has the one before as its only user, and the origin has own lines of evm-rpc."""
        chain = [a]
        while len(chain) < 5:
            up = self.b.users(chain[0])
            if len(up) != 1:
                return []
            chain.insert(0, up.pop())
            own = self.lines(chain[0])
            if own:
                return chain if len(chain) > 3 and all(x.startswith('evm_rpc/') for x in own) else []
        return []

    def names(self, a):
        return sorted({n for n in self.b.names(a) if METHOD.fullmatch(n) or n in NAMES})

    def population(self):
        mine = {a for a, o in self.owners.items() if o[0].split('/')[0] == ME and a in self.b.end}
        for a in self.b.starts:
            if self.b.types(a) & TYPES or self.names(a) or any(x[0].startswith('evm_rpc/') for x in self.b.locations(a)):
                mine.add(a)
        return mine | set(WITHOUT_WINDOW)

    def decide(self, a):
        """-> decision, rule, strength, evidence"""
        name, _, tag = self.owners.get(a, ('', ''))[0].partition('/')
        ruled = self.ruled.get(a)
        if ruled and ruled['strength'] in ('strong', 'probable') and ruled['owner_under_rules'] not in (ME, 'undecided'):
            return 'other:' + ruled['owner_under_rules'], ruled['rule'], ruled['strength'], 'RE-001-node115-ownership-rules: ' + ruled['evidence']
        own = self.lines(a)
        if own and all(x.startswith('evm_rpc/') for x in own):
            return ME, 'R5a', 'strong', 'own lines ' + ' '.join(own[:4])
        if types := sorted(self.b.types(a) & TYPES):
            return ME, 'R1', 'strong', 'derive text of ' + ' '.join(types)
        if own:
            return ('undecided' if name == ME else 'other:' + (name or 'open')), 'R7', 'weak', 'own lines of others: ' + ' '.join(own[:4])
        if tag:
            return 'library', 'R2', 'weak', 'library code on main (%s)' % self.owners[a][0]
        if names := self.names(a):
            if name in ('', ME):
                return ME, 'N', 'probable', 'passes the names ' + ' '.join(names[:5])
        if name in ('', ME) and (up := self.registered(a)):
            return ME, 'M', 'probable', 'closure of one RPC method: every path up the call graph ends after at most three generic steps in ' + ' '.join('%#x' % r for r in up)
        if name in ('', ME) and (chain := self.closure(a)):
            return ME, 'C', 'probable', 'reached only through generic code that %s of %#x instantiates: %s have one user each' % (self.lines(chain[0])[0], chain[0], ' '.join('%#x' % x for x in chain[1:]))
        if name == ME:
            return 'undecided', 'R7', 'weak', 'registered under evm-rpc; the body shows no line, type or name of an owner, so it stays as on main'
        return 'other:' + (name or 'open'), 'R7', 'weak', 'stays as on main'

    def table(self):
        rows = []
        for a in sorted(self.population()):
            up = sorted(self.b.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), *(re.sub(r'\s+', ' ', x) for x in self.decide(a)),
                         ' '.join('%#x' % x for x in up[:4]) + (' and %d more' % (len(up) - 4) if len(up) > 4 else '')])
        return rows


def registry(b, wanted=None):
    """start -> (owner, label, compare state, end). The state is worked out for the wanted functions only."""
    states, out = light.States(b.image), {}
    for w in light.windows():
        state = states.of(w) if wanted is None or w['start'] in wanted else 'not looked at'
        out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:150], state, w['end'])
    return out
def counted(r):
    """In the list: shown to be evm-rpc, or registered there without anything that shows an owner (weak.tsv)."""
    return r['decision'] == ME or r['decision'] == 'undecided' and r['owner_on_main'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def summarize(rows):
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'] == ME]
    left, new = [r for r in mine if not counted(r)], [r for r in count if r['owner_on_main'] != ME]
    part = lambda x: {'functions': len(x), 'bytes': size(x)}  # noqa: E731
    return {'target_sha256': light.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count) | {'states': group(count, 'compare_state'), 'strength': {k: part([r for r in count if r['strength'] == k]) for k in ('strong', 'probable', 'weak')},
                                    'rules': group(count, 'rule')},
            'registered_under_evm_rpc': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_with_a_library_tag_not_counted': len([r for r in rows if r['owner_on_main'].startswith(ME + '/') and not counted(r)]),
            'registered_under_evm_rpc_not_owned': part(left) | {'decisions': group(left, 'decision')},
            'owned_but_registered_elsewhere': part(new) | {'owners': group(new, 'owner_on_main')},
            'owned_without_a_matching_window': [r['start'] for r in count if r['compare_state'] not in ('raw-equal', 'relocation-qualified')]}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def pick(rows, columns):
    return text(columns, [[r[k] for k in columns] for r in rows])


def views(rows):
    """name -> text of every table that follows from inventory.tsv"""
    left = [r for r in rows if counted(r) and r['compare_state'] not in ('raw-equal', 'relocation-qualified')]
    out = {'open.tsv': pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'evidence']),
           'weak.tsv': pick([r for r in rows if counted(r) and r['strength'] == 'weak'], ['start', 'bytes', 'users', 'label_on_main'])}
    move = []
    for r in rows:
        if not r['owner_on_main'] or counted(r) == (r['owner_on_main'] == ME) or r['owner_on_main'].startswith(ME + '/') and not counted(r):
            continue
        assert r['strength'] in ('strong', 'probable'), r['start']
        move.append([r['start'], r['bytes'], r['owner_on_main'], ME if counted(r) else r['decision'].removeprefix('other:'), r['rule'], r['strength'], r['evidence']])
    out['moves.tsv'] = text(['start', 'bytes', 'owner_on_main', 'proposed', 'rule', 'strength', 'evidence'], move)
    return out


def write():
    b = light.Light()
    owners = {a: v[:2] for a, v in registry(b, ()).items()}
    d = Decider(b, owners)
    now = d.table()
    reg = registry(b, {int(r[0], 16) for r in now})
    rows = []
    for r in now:
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        assert o[3] in (None, int(r[1], 16)), 'extent of ' + r[0]
        rows.append(r + [o[0], o[2], o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    for name, t in views(rows).items():
        (HERE / name).write_text(t)
    summary = summarize(rows)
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
