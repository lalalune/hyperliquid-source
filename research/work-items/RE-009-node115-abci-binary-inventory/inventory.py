#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to abci. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, undecided.tsv, moves.tsv and summary.json; owner and compare state come from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

R1 to R7 are the rules of RE-001-node115-ownership-rules. A1 to A3 are the state-root tree: the two launchers that put the fields of Exchange into an array
of trait objects, the methods in the vtables of that trait that are reached from there, and the helpers that work on these objects. New code, MIT.
"""
import collections, csv, fnmatch, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import light  # noqa: E402

ME = 'abci'
LAUNCHERS = (0x2b7f5b0, 0x54423c0)
# QuorumStatus: abci in type-owners.tsv, l1-shared (one sign) in types.tsv of the ownership rules. MakeQuorumState: abci by its layer alone, and consensus registers its small readers.
UNSETTLED = {'QuorumStatus', 'MakeQuorumState'}
FOREIGN = re.compile(r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/)')
COLUMNS = 'start end bytes decision rule strength evidence kind users owner_on_main compare_state label_on_main'.split()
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
    fits = [(len(p), c['id']) for c in json.loads((ROOT / 'research/components.json').read_text())['components'] for p in c['patterns'] if fnmatch.fnmatchcase(path.replace('/src/', '/'), p)]
    return max(fits)[1]


def hand():
    out = {}
    for r in read('decisions.tsv'):
        for a in r['starts'].split():
            assert int(a, 16) not in out, a
            out[int(a, 16)] = (r['decision'], r['rule'], r['strength'], r['reason'])
    return out


class Tree:
    """The trait objects of the state root. A vtable has five words: drop glue or 0, size, alignment, visitor, constructor."""
    def __init__(self, b, launchers=LAUNCHERS):
        import capstone
        self.b, self.image = b, b.image
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.vtables, self.methods, self.helpers, self.seen, self.twin, self.refused = {}, collections.defaultdict(set), {}, {}, {}, set()
        self.follow(launchers)

    def code(self, a):
        """The digest of the body without its call, jump and rip-relative fields; None for a body too short to tell anything."""
        if a not in self.twin:
            self.twin[a] = self.b.db.execute('select twin from f where a=?', (a,)).fetchone()[0] if self.b.size[a] >= 64 else None
        return self.twin[a]

    def follow(self, starts, known=None):
        """Take the vtables that these functions form, their methods, the vtables that those form, and so on. With `known`, only tables that hold a known body start it."""
        todo = [(a, known) for a in starts]
        fresh = set()
        while todo:
            a, only = todo.pop()
            for v in sorted(self.body(a)[0]):
                if v in self.vtables or only is not None and not self.trait(v, only):
                    continue
                self.vtables[v] = self.words(v)
                for f, kind in zip(self.vtables[v][3:], ('visitor', 'constructor')):
                    if f not in self.methods:
                        fresh.add(f)
                        todo.append((f, None))
                    self.methods[f].add(kind)
        return fresh

    def trait(self, v, known):
        return any(f in self.methods or self.code(f) in known for f in self.words(v)[3:])

    def words(self, v):
        if v % 8 or not self.image.inside('.data.rel.ro', v, 40):
            return None
        w = [self.image.relative.get(p) or struct.unpack('<Q', self.image.read('.data.rel.ro', p, 8))[0] for p in range(v, v + 40, 8)]
        end = self.b.end
        return w if w[3] in end and w[4] in end and (w[0] == 0 or w[0] in end) and w[2] in (1, 2, 4, 8, 16) and w[1] < 1 << 20 and w[1] % w[2] == 0 else None

    def body(self, a):
        """The vtables of that shape whose address the function forms, and whether it calls through word 3 or 4 of a table."""
        from capstone import x86 as X
        if a not in self.seen:
            tables, through = set(), False
            for i in self.md.disasm(self.image.read('.text', a, self.b.size[a]), a):
                for o in i.operands:
                    if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP and self.words(i.address + i.size + o.mem.disp):
                        tables.add(i.address + i.size + o.mem.disp)
                    elif o.type == X.X86_OP_MEM and o.mem.disp in (0x18, 0x20) and not o.mem.index and (i.group(X.X86_GRP_CALL) or i.id == X.X86_INS_JMP):
                        through = True
            self.seen[a] = tables, through
        return self.seen[a]

    def grow(self, skip):
        """Functions that the tree calls and that work on its objects by themselves: they form one of its vtables, have the code of a method, or only serve the tree and call its methods."""
        b = self.b
        todo = set(self.methods) | set(LAUNCHERS)
        inside = set(todo)
        while todo:
            known = {self.code(m) for m in self.methods} - {None}
            fresh = set()
            for f in sorted({c for a in inside for c in b.uses(a, 'cas')} - inside - self.refused):
                tables, through = self.body(f)
                forms = any(self.trait(v, known) for v in tables)
                alone = b.users(f) <= inside | fresh
                if forms:
                    why = 'the tree calls it, and it forms vtables of the trait'
                elif self.code(f) in known:
                    why = 'the tree calls it, and it has the code of one of the methods'
                elif alone and b.uses(f, 'c') & (set(self.methods) | set(self.helpers)):
                    why = 'only the tree calls it, and it calls methods or helpers of the tree'
                elif alone and through:
                    why = 'only the tree calls it, and it calls the methods of the objects through their vtable'
                else:
                    continue
                if skip(f):
                    self.refused.add(f)
                    continue
                self.helpers[f] = why
                if forms:
                    fresh |= self.follow([f], known)
                fresh.add(f)
            todo = fresh - inside
            inside |= fresh
        for f in set(self.helpers) & set(self.methods):
            del self.helpers[f]


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label); used for the rows that nothing in the binary decides, and for the library tag."""
        self.b, self.owners, self.hand = b, owners, hand()
        self.travel = {(r['file'], int(r['line'])) for r in table('RE-001-node115-ownership-rules/travelling-lines.tsv')}
        self.ruled = {int(r['address'], 16): r for r in table('RE-001-node115-ownership-rules/effects.tsv')}
        self.leads = {int(r['start'], 16): r['lead'] for r in read('leads.tsv')}
        self.type_owner = {r['type']: r['owner'].removeprefix('component:') for r in table('RE-001-node115-function-owners/type-owners.tsv')}
        self.type_owner |= {r['type']: r['owner'] for r in table('RE-001-node115-ownership-rules/types.tsv') if r['published'] != 'no'}
        self.keys = {}
        for r in read('keys.tsv'):
            for a in r['starts'].split():
                a = int(a, 16)
                if not set(r['keys'].split()) <= set(b.names(a)):
                    raise SystemExit('%#x does not hold %s' % (a, r['keys']))
                self.keys[a] = r['type'], r['keys']
        self.tree = Tree(b)
        self.tree.grow(lambda f: '/' in owners.get(f, ('',))[0] or self.strong(f) or self.lines(f))

    def strong(self, a):
        r = self.ruled.get(a)
        return r and r['strength'] in ('strong', 'probable') and r['owner_under_rules'] not in (ME, 'undecided')

    def users(self, a):
        return self.b.users(a)

    def lines(self, a):
        return sorted({'%s:%d' % x for x in self.b.first_party(a) if x not in self.travel and not FOREIGN.match(x[0])})

    def kind(self, a):
        return ' '.join(sorted(self.tree.methods.get(a, ()))) or ('launcher' if a in LAUNCHERS else 'helper' if a in self.tree.helpers else '')

    def population(self):
        b = self.b
        out = set(LAUNCHERS) | set(self.tree.methods) | set(self.tree.helpers) | self.tree.refused | set(self.hand) | set(self.keys) | set(self.leads)
        out |= {a for a, o in self.owners.items() if o[0].split('/')[0] == ME and a in b.end}
        out |= {a for a, in b.db.execute("select a from f where loc like '%l1/src/abci/%'") if any(owner_of(x.split(':')[0]) == ME for x in self.lines(a))}
        mine = [t for t, o in self.type_owner.items() if o == ME and t not in UNSETTLED]
        return out | {a for a, ty in b.db.execute("select a, ty from f where ty != ''") if {t.split('::')[0] for t in ty.split('|')} & set(mine)}

    def decide(self, a):
        """-> decision, rule, strength, evidence"""
        name, _, tag = self.owners.get(a, ('', ''))[0].partition('/')
        ruled = self.ruled.get(a)
        if a in self.hand:
            return self.hand[a]
        if self.strong(a):
            return 'other:' + ruled['owner_under_rules'], ruled['rule'], ruled['strength'], 'RE-001-node115-ownership-rules: ' + ruled['evidence']
        note = ''
        if own := self.lines(a):
            homes = {owner_of(x.split(':')[0]) for x in own}
            if homes == {ME}:
                return ME, 'R5a', 'strong', 'own lines ' + ' '.join(own[:4])
            if ME not in homes and len(homes) == 1 and (name in ('', ME) or name in homes):
                return 'other:' + homes.pop(), 'R5a', 'strong', 'own lines ' + ' '.join(own[:4])
            note = '; lines of several components: ' + ' '.join(own[:4])
        types = self.b.types(a)
        homes = {self.type_owner.get(t, 'unknown') for t in types}
        if types and homes == {ME} and not types & UNSETTLED:
            return ME, 'R1', 'strong', 'derive text of ' + ' '.join(sorted(types))
        if a in self.keys:
            return ME, 'R1', 'strong', '%s: reads, writes or prints it with %s' % self.keys[a]
        if types and not note:
            note = '; it holds ' + ' '.join(sorted(types)[:4])
        if a in LAUNCHERS:
            return ME, 'A1', 'probable', 'state-root launcher: it forms %d vtables of the trait over the fields of Exchange' % len(self.tree.body(a)[0])
        if self.b.uses(a, 'c') & set(LAUNCHERS):
            return ME, 'A1', 'probable', 'state-root hasher: it calls the launcher and hands on the tree'
        if tag:
            return 'library', 'R2', 'weak', 'library code on main (%s)' % self.owners[a][0]
        if a in self.tree.methods and name in ('', ME):
            return ME, 'A2', 'probable', 'state-root tree: %s in a vtable that a function of the tree forms; no evidence names the owner of the receiver type' % self.kind(a)
        if a in self.tree.helpers and name in ('', ME):
            return ME, 'A3', 'probable', 'state-root tree: ' + self.tree.helpers[a]
        if name == ME:
            return 'undecided', 'R7', 'weak', 'registered under abci; nothing in the body shows an owner, so it stays as on main%s. A type, a key set, a line or a receiver decides it' % note
        if name:
            return 'other:' + name, 'R7', 'weak', 'it stays as on main' + note
        lead = self.leads.get(a, 'none')
        return 'undecided', 'R7', 'weak', 'no window and no evidence of its own%s; lead: %s. A compiled source that equals the body, or a receiver, decides it' % (note, lead)

    def table(self):
        rows = []
        for a in sorted(self.population()):
            decision, rule, strength, evidence = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, strength, re.sub(r'\s+', ' ', evidence), self.kind(a),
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
    """In the list: shown to be abci, or registered there without anything that shows an owner (weak.tsv)."""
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
            'registered_under_abci': part(mine) | {'states': group(mine, 'compare_state')},
            'registered_with_a_library_tag_not_counted': len([r for r in rows if r['owner_on_main'].startswith(ME + '/') and not counted(r)]),
            'registered_under_abci_not_owned': part(left) | {'decisions': group(left, 'decision')},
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
    out = {'open.tsv': pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'owner_on_main', 'rule', 'evidence']),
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
