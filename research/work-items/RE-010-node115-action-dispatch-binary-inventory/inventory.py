#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to action-dispatch. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, undecided.tsv, moves.tsv and summary.json; owner and compare state come from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

R1 to R7 are the rules of RE-001-node115-ownership-rules. D1 to D4 are the scope of this component, which has no source file of its own in the
panic Locations of #115: the switches over the 92 variants of Action, the functions that their arms select, the functions that hand an action to them,
and the checks in front of every handler. New code, MIT.
"""
import collections, csv, fnmatch, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import light  # noqa: E402

ME, ARMS = 'action-dispatch', 92
# switch -> what it is. The scripts check that each loads a 92-entry jump table whose arms all lie inside it.
ROUTERS = {0x2bda7c0: 'outer router, central copy', 0x54a3a00: 'outer router, timed copy', 0x54a2f90: 'outer router, recording copy',
           0x2bdbaa0: 'inner router, central copy', 0x55f99b0: 'inner router, timed copy', 0x55faa80: 'inner router, recording copy'}
OUTER = (0x2bda7c0, 0x54a3a00, 0x54a2f90)
SELECTORS = {0x2bdb5b0: 'key selector, central copy', 0x4e0fd10: 'key selector, recording copy', 0x4e10080: 'key selector, timed copy',
             0x2bdb920: 'group selector, central copy', 0x4d90ba0: 'group selector, timed copy', 0x4d90d40: 'group selector, recording copy',
             0x36c3030: 'delay selector'}
# The delay selector asks methods of the action types themselves (action-wire, R4), so its arms select nothing for this component.
ARMED = [a for a in SELECTORS if a != 0x36c3030]
SHARED = 60  # an arm function that more functions than this use is a common helper and is not selected by an arm
FOREIGN = re.compile(r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/)')
COLUMNS = 'start end bytes decision rule strength evidence arms users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:9]
ITEMS = ROOT / 'research/work-items'


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def table(path):
    with (ITEMS / path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def owner_of(path):
    """The path rule of research/components.json: the longest pattern that fits."""
    fits = [(len(p), c['id']) for c in json.loads((ROOT / 'research/components.json').read_text())['components'] for p in c['patterns'] if fnmatch.fnmatch(path.replace('/src/', '/'), p)]
    return max(fits)[1]


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['rule'], r['strength'], r['reason'])
    return out


def switch(b, a):
    """The jump table of 92 entries that the function loads, or None."""
    import capstone
    from capstone import x86 as X
    im, md = b.image, capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for i in md.disasm(im.read('.text', a, b.size[a]), a):
        if i.id == X.X86_INS_LEA and i.operands[1].mem.base == X.X86_REG_RIP:
            to = i.address + i.size + i.operands[1].mem.disp
            if im.inside('.rodata', to, 4 * ARMS) and all(a <= to + e < b.end[a] for e in struct.unpack('<%di' % ARMS, im.read('.rodata', to, 4 * ARMS))):
                return to
    return None


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label); used for the rows that nothing in the binary decides, and for the library tag."""
        self.b, self.owners, self.hand = b, owners, hand()
        self.travel = {(r['file'], int(r['line'])) for r in table('RE-001-node115-ownership-rules/travelling-lines.tsv')}
        self.ruled = {int(r['address'], 16): r for r in table('RE-001-node115-ownership-rules/effects.tsv')}
        self.leads = {int(r['start'], 16): r['lead'] for r in read('leads.tsv')}
        for a in list(ROUTERS) + list(SELECTORS):
            if switch(b, a) is None:
                raise SystemExit('%#x has no jump table over the %d variants of Action' % (a, ARMS))
        self.arms = collections.defaultdict(list)
        for r in table('RE-010-node115-action-entry-inventory/entries.tsv'):
            for part in ('wrapper', 'handler'):
                if r[part + '_va'] != '-':
                    self.arms[int(r[part + '_va'], 16)].append('%s %s %s:%s' % (r['copy'], part, r['index'], r['variant']))
        self.wrappers = {c: {int(r['wrapper_va'], 16) for r in table('RE-010-node115-action-entry-inventory/entries.tsv') if r['copy'] == c} for c in ('central', 'timed', 'recording')}
        for s in ARMED:
            what = SELECTORS[s]
            for c in sorted(b.uses(s, 'c')):
                if len(self.users(c)) <= SHARED:
                    self.arms[c].append('called by the arms of the ' + what)

    def users(self, a):
        return self.b.users(a)

    def routed(self, a):
        return ' and the '.join(ROUTERS[r] for r in OUTER if r in self.b.uses(a, 'c') and a not in ROUTERS and a not in self.arms)

    def lines(self, a):
        return sorted({'%s:%d' % x for x in self.b.first_party(a) if x not in self.travel and not FOREIGN.match(x[0])})

    def admits(self, a):
        """The copies of which at least 90 of the 92 wrappers call it, or call a function with the same code."""
        out = set()
        for t in self.b.twins(a) if self.b.size[a] >= 64 else {a}:
            up = self.b.users(t, 'c')
            out |= {c for c, own in self.wrappers.items() if len(up & own) >= ARMS - 2}
        return sorted(out)

    def population(self):
        core = set(ROUTERS) | set(SELECTORS) | set(self.arms)
        near = {c for a in core for c in self.b.uses(a)}
        return core | near | {u for a in OUTER for u in self.users(a)} | {a for a, o in self.owners.items() if o[0].split('/')[0] == ME and a in self.b.end} | set(self.hand) | set(self.leads)

    def decide(self, a):
        """-> decision, rule, strength, evidence"""
        name, _, tag = self.owners.get(a, ('', ''))[0].partition('/')
        ruled = self.ruled.get(a)
        if a in self.hand:
            return self.hand[a]
        if ruled and ruled['strength'] in ('strong', 'probable') and ruled['owner_under_rules'] not in (ME, 'undecided'):
            return 'other:' + ruled['owner_under_rules'], ruled['rule'], ruled['strength'], 'RE-001-node115-ownership-rules: ' + ruled['evidence']
        if a in ROUTERS or a in SELECTORS:
            return ME, 'D1', 'strong', 'switch over the 92 variants of Action: ' + (ROUTERS.get(a) or SELECTORS[a])
        if own := self.lines(a):
            return 'other:' + (name if name and name != ME else owner_of(own[0].split(':')[0])), 'R5a', 'strong', 'own lines ' + ' '.join(own[:4])
        if tag:
            return 'library', 'R2', 'weak', 'library code on main (%s)' % self.owners[a][0]
        if self.routed(a):
            return ME, 'D3', 'probable', 'executes one action: it hands the action to the ' + self.routed(a) + ', and nothing in it names another component'
        if a in self.arms:
            strength = 'strong' if any('handler' in x or 'wrapper' in x for x in self.arms[a]) else 'probable'
            return ME, 'D2', strength, 'selected by the action: ' + '; '.join(self.arms[a][:3])
        if copies := self.admits(a):
            return ME, 'D4', 'probable', 'admission check in front of the handlers: every wrapper of the %s copy calls it or a function with the same code' % ' and '.join(copies)
        if name == ME:
            return 'undecided', 'R7', 'weak', 'registered under action-dispatch; nothing in the body shows an owner, so it stays as on main. A type, a key set, a line or a receiver decides it'
        if name:
            return 'other:' + name, 'R7', 'weak', 'no arm selects it and nothing in the body shows an owner; it stays as on main'
        lead = self.leads.get(a, 'none')
        if lead.startswith(ME):
            return 'undecided', 'R7', 'weak', 'no window, no line of its own, no type; the owner table has it here because of its callers alone. A compiled source that equals the body, or a receiver, decides it'
        return 'not dispatch', 'R7', 'weak', 'no switch selects it, it hands no action to a router and is no admission check; it has no window, and its own owner is open; lead: ' + lead

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, rule, strength, evidence = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, strength, re.sub(r'\s+', ' ', evidence), '; '.join(self.arms.get(a, ())[:6]),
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
    """In the list: shown to be action-dispatch, or registered there without anything that shows an owner (weak.tsv)."""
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
    open_ = [r for r in rows if r['decision'] == 'undecided' and not counted(r)]
    return {'target_sha256': light.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'owned': part(count) | {'states': group(count, 'compare_state'), 'strength': {k: part([r for r in count if r['strength'] == k]) for k in ('strong', 'probable', 'weak')},
                                    'rules': group(count, 'rule')},
            'registered_under_action_dispatch': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_with_a_library_tag_not_counted': len([r for r in rows if r['owner_on_main'].startswith(ME + '/') and not counted(r)]),
            'registered_under_action_dispatch_not_owned': part(left) | {'decisions': group(left, 'decision')},
            'owned_but_registered_elsewhere': part(new) | {'owners': group(new, 'owner_on_main')},
            'owned_without_a_matching_window': [r['start'] for r in count if r['compare_state'] not in ('raw-equal', 'relocation-qualified')],
            'undecided_and_not_counted': part(open_)}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def pick(rows, columns):
    return text(columns, [[r[k] for k in columns] for r in rows])


def views(rows):
    """name -> text of every table that follows from inventory.tsv"""
    left = [r for r in rows if counted(r) and r['compare_state'] not in ('raw-equal', 'relocation-qualified')]
    out = {'open.tsv': pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'arms']),
           'weak.tsv': pick([r for r in rows if counted(r) and r['strength'] == 'weak'], ['start', 'bytes', 'users', 'label_on_main']),
           'undecided.tsv': pick([r for r in rows if r['decision'] == 'undecided' and not counted(r)], ['start', 'end', 'bytes', 'evidence', 'users'])}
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
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] == ['--write']:
        write()
    elif sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        raise SystemExit(__doc__)
