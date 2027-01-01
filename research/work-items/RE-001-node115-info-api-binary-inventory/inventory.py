#!/usr/bin/env python3
"""Decide for every candidate function of node #115 whether it belongs to info-api. See README.md.

  inventory.py --write    inventory.tsv, open.tsv, weak.tsv, moves.tsv and summary.json, with owner and compare state read from the registry
  inventory.py --check    decide again from the binary and compare; checks and corruption controls

The rules (R1 to R7) are those of RE-001-node115-ownership-rules. A weak row never changes an owner. The binary is read as data and never run.
The registry gives only the owner on main and the compare state. New code, MIT.
"""
import collections, csv, fnmatch, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import bodykeys, features  # noqa: E402,E401
from glue import Glue  # noqa: E402

ME = 'info-api'
TYPE = 'NodeInfoRequest'  # the request enum of the API; the only type of info-api that holds a derive text in #115
FILES = 'info_server/src/'
REPLY = 0x2f00c30         # writes the reply: 55 arms, one per reply type
CORE, SERDE = 'foundation/rust-core', 'foundation/vendored-crates'
LIMIT = 600
COLUMNS = 'start end bytes decision rule strength lead evidence paths users owner_on_main compare_state label_on_main'.split()
KEY = COLUMNS[:10]


def read(name):
    with (HERE / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


def hand():
    return {int(a, 16): r for r in read('decisions.tsv') for a in r['starts'].split()}


def rulings():
    """start -> (owner, rule, strength, evidence): the strong and probable rows of effects.tsv that change an owner to or from info-api."""
    out = {}
    with (ROOT / 'research/work-items/RE-001-node115-ownership-rules/effects.tsv').open() as f:
        for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            if r['strength'] != 'weak' and r['owner_under_rules'] != r['owner_on_main'] and ME in (r['owner_under_rules'], r['owner_on_main']):
                out[int(r['address'], 16)] = r['owner_under_rules'], r['rule'], r['strength'], 'RE-001-node115-ownership-rules/effects.tsv: ' + r['evidence']
    return out


def travelling():
    """(file, line) that is inlined into other modules, from the ownership rules"""
    with (ROOT / 'research/work-items/RE-001-node115-ownership-rules/travelling-lines.tsv').open() as f:
        return {(r['file'], int(r['line'])) for r in csv.DictReader(f, delimiter='\t')}


def of_path(path):
    """The component of a first-party source file, by the patterns of research/components.json (the longest pattern wins)."""
    best = '', ''
    for c in json.loads((ROOT / 'research/components.json').read_text())['components']:
        for p in c.get('patterns') or ():
            if fnmatch.fnmatch(path.replace('/src/', '/', 1), p) and len(p) > len(best[0]):
                best = p, c['id']
    return best[1]


class Decider:
    def __init__(self, b, owners):
        """owners: start -> (owner on main, label). Only the default owner is taken from it, never the evidence."""
        self.b, self.owners, self.hand, self.glue, self.travels = b, owners, hand(), Glue(b), travelling()
        self.type_of = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        # A function that passes &dyn Expected holds the vtable whose fourth entry is the expecting function of a visitor.
        self.expects = collections.defaultdict(set)
        for a, t in self.type_of.items():
            if TYPE in t and b.size[a] < 64:
                for s in b.slots.get(a, ()):
                    for u in b.data_users.get(s - 0x18, ()):
                        self.expects[u].add(a)
        self.said, self.found, self.ruled = {}, {}, rulings()
        for a, r in self.hand.items():
            if r['keys'] and not bodykeys.holds(b, a, r['how'], r['keys'].split()):
                raise SystemExit('%#x: decisions.tsv says that %s are %s; the body does not show it' % (a, r['keys'], r['how']))

    def users(self, a):
        b = self.b
        return (b.callers.get(a, set()) | b.taken.get(a, set()) | b.slot_users.get(a, set())) - {a}

    def files(self, a):
        """First-party lines that stay at home."""
        return {x[0] for x in self.b.first_party(a) if (x[0], x[1]) not in self.travels}

    def own(self, a):
        """(rule, strength, evidence) if the function itself shows info-api, else None"""
        if a not in self.said:
            self.said[a] = self._own(a)
        return self.said[a]

    def _own(self, a):
        types, files = self.type_of[a], self.files(a)
        if a in self.ruled:
            return self.ruled[a][1:] if self.ruled[a][0] == ME else None
        if a in self.hand:
            r = self.hand[a]
            return (r['rule'], r['strength'], r['reason']) if r['decision'] == ME else None
        if types:
            return ('R1', 'strong', 'names ' + TYPE) if types == {TYPE} and not files - {f for f in files if f.startswith(FILES)} else None
        if files:
            return ('R5a', 'strong', 'every first-party line that stays at home is in ' + ' '.join(sorted(files))) if all(f.startswith(FILES) for f in files) else None
        if self.b.size[a] > 200 and self.expects.get(a):
            return 'R1', 'strong', 'visitor code with the expecting text of ' + TYPE
        return None

    def reply(self, a):
        """The field names that a writer of a reply type stores: two or more, and every path up ends in the reply writer or in info-api."""
        if a not in self.found:
            names = {n for n in self.b.names[a] if len(n) > 1 and re.fullmatch(r'[a-z][A-Za-z0-9]*', n)}
            keys = sorted(bodykeys.written(self.b, a) & names) if len(names) > 1 else []
            self.found[a] = [k for k in keys if len(k) > 1 and not any(k != o and k in o for o in keys)]
        return self.found[a]

    def named(self, a):
        return self.type_of[a] | self.files(a)

    def paths(self, a):
        """info-api: every path up the call graph first meets a function that shows info-api. outside: none does."""
        seen, queue, ours, named, roots = {a}, [a], set(), set(), set()
        while queue and len(seen) < LIMIT:
            x = queue.pop()
            up = self.users(x)
            if not up:
                roots.add(x)
            for c in up - seen:
                seen.add(c)
                if self.own(c):
                    ours.add(c)
                elif self.named(c):
                    named |= self.named(c)
                else:
                    queue.append(c)
        if len(seen) >= LIMIT:
            return 'many', named
        return ('outside' if not ours else 'mixed' if named or roots else ME), named

    def below(self, start):
        """Functions reached from `start` whose every user is in `start` or in this set, at any depth."""
        b, held = self.b, collections.defaultdict(set)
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

    def population(self, near=True):
        """near: also the functions without a window that call or take the address of one of info-api (the registry says which have none)."""
        b = self.b
        core = {a for a in b.starts if self.own(a)}
        mine = {a for a, (o, _) in self.owners.items() if o.split('/')[0] == ME and a in b.end}
        lines = {a for a in b.starts if any(f.startswith(FILES) for f in self.files(a))}
        near = {u for a in core | mine for u in self.users(a) if near and u not in self.owners}
        return core | mine | lines | near | self.below(core | mine) | set(self.hand)

    def decide(self, a):
        """-> decision, rule, strength, lead, evidence, paths"""
        b = self.b
        where, named = self.paths(a)
        owner = self.owners.get(a, ('', ''))[0]
        name, _, tag = owner.partition('/')
        ends = {ME: 'every path up the call graph ends in a function that shows info-api', 'outside': 'no path up the call graph meets info-api first',
                'mixed': 'its users are functions of info-api and others', 'many': 'used from more than %d functions' % LIMIT}[where]
        if named and where in ('outside', 'mixed'):
            ends += '; named users: ' + ' '.join(sorted(named)[:4])
        if a in self.hand:
            r = self.hand[a]
            if r['paths'] not in ('any', where):
                raise SystemExit('%#x: decisions.tsv says %s, the call graph says %s' % (a, r['paths'], where))
            return r['decision'], r['rule'], r['strength'], '', r['reason'], where
        if self.ruled.get(a, (ME,))[0] != ME and not self.glue.is_glue(a):
            return 'other:' + self.ruled[a][0], *self.ruled[a][1:3], '', self.ruled[a][3], where
        if own := self.own(a):
            return ME, own[0], own[1], '', own[2], where
        files, types = self.files(a), self.type_of[a]
        if self.glue.is_glue(a):
            return ('library' if tag else 'other:' + CORE), 'R2', 'strong', '', 'drop glue: it takes only the pointer, calls only release code at every depth and holds no line, text or type', where
        home = {of_path(f) for f in files}
        if files and not types and len(home) == 1 and home != {ME} and '' not in home:
            return 'other:' + home.pop(), 'R5a', 'strong', '', 'every first-party line that stays at home is in ' + ' '.join(sorted(files)), where
        keys = self.reply(a) if where == ME else []
        if len(keys) > 1:
            ends = 'writes the field names %s for the reply writer; the reply enum carries types of every component, so that it holds this one says nothing (as for the message carriers of T3); ' % ' '.join(keys[:8]) + ends
        if tag:
            return 'library', 'R2', 'weak', '', '%s code; ' % tag + ends, where
        if types or files:
            ends = 'names ' + ' '.join(sorted(types | files)[:4]) + '; ' + ends
        if name == ME:
            return 'undecided', 'R7', 'weak', ME, 'nothing in the body shows its owner, so it stays as on main; ' + ends + '. A type, key set or line decides it', where
        if not name:
            inlined = sorted({of_path(x[0]) for x in b.first_party(a)} - {''})
            lead = ' '.join(inlined) or (ME if where == ME else '')
            return 'undecided', 'R7', 'weak', lead, 'no registered window; ' + ('its lines travel: ' + ' '.join(sorted({x[0] for x in b.locations[a]} )[:3]) + '; ' if inlined else '') + ends + '. A type, key set or line decides it', where
        return 'other:' + name, 'R7', 'weak', ME if where == ME else '', 'shows nothing of info-api; ' + ends, where

    def table(self, starts=None):
        rows = []
        for a in sorted(self.population() if starts is None else starts):
            decision, rule, strength, lead, evidence, where = self.decide(a)
            up = sorted(self.users(a))
            rows.append(['%#x' % a, '%#x' % self.b.end[a], str(self.b.size[a]), decision, rule, strength, lead, re.sub(r'\s+', ' ', evidence), where,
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
            out[w['start']] = (w['component'] + ('/' + w['dependency'] if w.get('dependency') else ''), re.sub(r'\s+', ' ', w.get('label') or '')[:110], state, w['end'])
    return out


def counted(r):
    """In the list: shown to be info-api, registered there without anything that shows an owner (weak.tsv), or without a window and a lead to info-api (open.tsv)."""
    return r['decision'] == ME or r['decision'] == 'undecided' and r['lead'] == ME


def size(rows):
    return sum(int(r['bytes']) for r in rows)


def group(rows, key):
    return dict(sorted(collections.Counter(r[key] or 'none' for r in rows).items()))


def summarize(rows):
    part = lambda x: {'functions': len(x), 'bytes': size(x)}  # noqa: E731
    count = [r for r in rows if counted(r)]
    mine = [r for r in rows if r['owner_on_main'] == ME]
    new = [r for r in count if r['owner_on_main'] not in ('', ME)]
    left = [r for r in mine if not counted(r)]
    return {'target_sha256': features.scan.SHA, 'functions_examined': len(rows), 'decisions': group(rows, 'decision'),
            'counted': part(count) | {'states': group(count, 'compare_state'), 'strength': {k: part([r for r in count if r['strength'] == k]) for k in ('strong', 'probable', 'weak')}},
            'registered_under_info_api': part(mine), 'registered_with_a_library_tag': group([r for r in rows if r['owner_on_main'].startswith(ME + '/')], 'decision'),
            'registered_here_but_not_owned': part(left) | {'decisions': group(left, 'decision')},
            'owned_but_registered_elsewhere': part(new) | {'owners': group(new, 'owner_on_main')},
            'counted_without_a_match': [r['start'] for r in count if r['compare_state'] not in ('raw-equal', 'relocation-qualified')],
            'without_a_window_and_without_a_lead': [r['start'] for r in rows if r['decision'] == 'undecided' and not counted(r)]}


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def pick(rows, columns):
    return text(columns, [[r[k] for k in columns] for r in rows])


def still_open(rows):
    left = [r for r in rows if counted(r) and r['compare_state'] not in ('raw-equal', 'relocation-qualified') or r['decision'] == 'undecided' and not counted(r)]
    return pick(sorted(left, key=lambda r: (-int(r['bytes']), int(r['start'], 16))), ['start', 'end', 'bytes', 'compare_state', 'decision', 'strength', 'lead', 'evidence'])


def moves(rows):
    """Owner changes that a strong or probable row asks for. Proposals: no window is moved by this packet."""
    out = []
    for r in rows:
        o = r['owner_on_main']
        if r['strength'] == 'weak' or not o or counted(r) == (o == ME) or o.startswith(ME + '/') and not counted(r):
            continue
        out.append([r['start'], r['bytes'], o, ME if counted(r) else r['decision'].removeprefix('other:'), r['rule'], r['strength'], r['evidence']])
    return text(['start', 'bytes', 'owner_on_main', 'proposed', 'rule', 'strength', 'evidence'], out)


def weak(rows):
    """Counted functions whose owner nothing in the body shows. They stay as on main and prove nothing."""
    return pick([r for r in rows if counted(r) and r['strength'] == 'weak'], ['start', 'bytes', 'owner_on_main', 'paths', 'evidence'])


def write():
    reg = registry()
    b = features.Binary()
    d = Decider(b, {a: v[:2] for a, v in reg.items()})
    rows = []
    for r in d.table():
        o = reg.get(int(r[0], 16), ('', '', 'none', None))
        rows.append(r + [o[0], o[2] if o[3] in (None, int(r[1], 16)) else 'extent-mismatch', o[1]])
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    rows = read('inventory.tsv')
    for name, f in (('open.tsv', still_open), ('moves.tsv', moves), ('weak.tsv', weak)):
        (HERE / name).write_text(f(rows))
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
