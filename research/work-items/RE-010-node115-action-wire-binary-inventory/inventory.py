#!/usr/bin/env python3
"""Function list of component action-wire in node #115, decided from the binary. Rules and limits: README.md.

  inventory.py --write   read the registry as it is now, decide, and write the tables and summary.json
  inventory.py --check   decide again from the binary and the registry columns stored in action-wire.tsv, compare, run the corruption controls
  inventory.py --drift   compare the stored registry columns with the registry as it is now (information only)
The target is parsed as data and never run. The first run decodes every function (one to two minutes) into the ignored work/ folder.
"""
import collections, copy, csv, functools, hashlib, io, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE / 'tool'), str(ROOT / 'tools')]
import scan  # noqa: E402
sys.path.insert(0, str(HERE / 'tool'))  # scan puts RE-001 first, which has a features.py too
import features, rules  # noqa: E402,E401
import byte_progress as bp  # noqa: E402
import catalogue  # noqa: E402

ME = 'action-wire'
TYPE_TABLE = 'research/work-items/RE-001-node115-function-owners/type-owners.tsv'
SETTLED = ('reviewed', 'file', 'path', 'payload', 'holder')  # bases of the landed type table that name an owner
CONTAINERS = {'UniqueKeyState', 'ValidatorL1VoteTracker', 'ActionTracker', 'UnvalidatedCollection'}  # hold an action as a key or element
FILES = ('l1/src/action/',)
VOTE_VARIANTS = set('DQCPGOE')                               # ValidatorL1VoteAction, RE-010-node115-action-wire-function-inventory
SHARED = re.compile(r'(?i)L1Map|l1_map|SmallMap|small map|64-entry pair map|Unvalidated(?:Vec|Set|Map|Collection)?\b')
COLUMNS = ('start end bytes decision counted basis evidence would_decide registered_owner registered_dependency registered_id window').split()
COUNTED = re.compile(rb'(?:struct|struct variant|tuple struct) ([A-Z]\w*?) with (\d+) elements?')
Reg = collections.namedtuple('Reg', 'component dependency id window')
NONE = Reg('', '', '', 'none')
RULINGS = HERE / 'rulings.tsv'                               # owner rulings that no rule below can see
hexes = lambda s, n=4: ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')  # noqa: E731


def type_table():
    with (ROOT / TYPE_TABLE).open() as f:
        return {r['type']: (r['owner'].replace('component:', ''), r['basis']) for r in csv.DictReader(f, delimiter='\t')}


def rulings():
    with RULINGS.open() as f:
        return {int(r['start'], 16): (r['decision'], False, 'ruling', r['evidence'], r['would_decide']) for r in csv.DictReader(f, delimiter='\t')}


class Decide:
    """reg: start -> Reg. landed: start -> action-wire type that the label of the registered (landed) match names, or ''."""

    def __init__(self, b, reg, landed, table):
        self.b, self.reg, self.landed, self.table = b, reg, landed, table
        self.tool = rules.run(b, ME)
        self.ruled = rulings()
        self.types = {a: {t.split('::')[0] for t in v} for a, v in b.types.items() if v}
        self.everything = set().union(*self.types.values()) if self.types else set()
        self.known = self.everything | set(table)
        self.held = rules.containers(b)
        self.near = functools.lru_cache(None)(self._near)
        self._own_types()
        self._locations()
        self._names()

    # Types ------------------------------------------------------------------------------------------------------------
    def _own_types(self):
        """Settled action-wire types of the landed table, and unsettled ones that #115 decodes only inside them."""
        self.settled = {t for t, v in self.table.items() if v[0] == ME and v[1] in SETTLED}
        unsettled = {t for t in self.everything if self.table.get(t, ('', ''))[1] not in SETTLED} - CONTAINERS
        uses = collections.defaultdict(set)  # types whose decoders reach a function that passes only the bare name of t
        for a in self.b.starts:
            found = unsettled.intersection(self.b.names[a]) if a not in self.types else ()
            if found and len(self.known.intersection(self.b.names[a])) == 1:
                uses[next(iter(found))] |= self.near(a)[0]
        # A type that the landed table gives to another component, even as "split", stays there: being held is a use, not an owner.
        foreign = {t for t in unsettled if self.table.get(t, ('', ''))[0] not in ('', ME)}
        self.part = set()
        while True:
            own = self.settled | self.part
            new = {t for t in unsettled - foreign - self.part if self.held[t] & own and self.held[t] | uses[t] <= own | CONTAINERS | {t}}
            if not new:
                break
            self.part |= new
        self.mine = self.settled | self.part

    def type_owner(self, t):
        owner, basis = self.table.get(t, ('', ''))
        if t in self.mine:
            return ME
        if basis in SETTLED:
            return owner
        homes = {self.type_owner(h) for h in self.held.get(t, ()) if self.table.get(h, ('', ''))[1] in SETTLED or h in self.mine}
        return homes.pop() if len(homes) == 1 and '' not in homes else ''

    # Locations --------------------------------------------------------------------------------------------------------
    def _locations(self):
        """As RE-001: a Location travels when functions holding it also hold Locations of two or more other components."""
        doc = json.loads((ROOT / 'research/components.json').read_text())
        parts = [c for c in doc['components']]
        owner = functools.lru_cache(None)(lambda p: catalogue.owner(p.replace('/src/', '/', 1), parts))
        beside = collections.defaultdict(set)
        first = {a: {(x, owner(x[0])) for x in self.b.first_party(a)} for a in self.b.starts if self.b.locations[a]}
        for s in first.values():
            for x, c in s:
                beside[x] |= {d for _, d in s} - {c}
        low = re.compile(rules.UTILITY)
        self.home = {a: {c for x, c in s if len(beside[x]) < 2 and not low.match(x[0])} for a, s in first.items()}
        holders = collections.Counter(x for s in first.values() for x, _ in s)
        for a, s in first.items():
            others = [x for x, c in s if c != ME and not low.match(x[0])]
            if any(x[0].startswith(FILES) for x, _ in s) and all(holders[x] >= 20 for x in others):
                self.home[a] = {ME}  # its other Locations are asserts of small accessors, each inlined into 20 functions or more
        self.home_text = {a: ' '.join('%s:%d' % x[:2] for x, c in sorted(s) if (len(beside[x]) < 2 or c == ME and self.home[a] == {ME}) and not low.match(x[0])) for a, s in first.items()}

    # Names ------------------------------------------------------------------------------------------------------------
    def bare(self, a):
        return self.known.intersection(self.b.names[a])

    def _names(self):
        self.of_type, index = collections.defaultdict(set), collections.defaultdict(set)
        for a in self.b.starts:
            ts = self.types.get(a) or self.bare(a)
            if len(ts) == 1:
                self.of_type[next(iter(ts))].update(n for n in self.b.names[a] if len(n) <= 40)
        for t, s in self.of_type.items():
            for n in s:
                index[n].add(t)
        self.index = index
        self.elements = collections.defaultdict(set)
        for m in COUNTED.finditer(self.b.image.data):
            self.elements[m[1].decode()].add(int(m[2]))
        self.long = {a: frozenset(n for n in self.b.names[a] if len(n) >= 3) for a in self.b.starts if len(self.b.names[a]) >= 8}

    def _near(self, a):
        """Types of the nearest callers that name a type, and whether the walk up was complete."""
        b, seen, queue, hit = self.b, {a}, [a], set()
        while queue:
            x = queue.pop()
            for c in b.callers[x] | b.taken[x] | b.slot_users.get(x, set()):
                if c not in seen:
                    seen.add(c)
                    if c in self.types:
                        hit |= self.types[c]
                    else:
                        queue.append(c)
            if len(seen) > 400:
                return hit, False
        return hit, True

    def visitor(self, a):
        """Derived field or variant visitor: names no type, compares only names of T, and is reached only from decoders of T."""
        names = [n for n in self.b.names[a] if len(n) <= 40]
        if not (len(names) >= 2 or names and len(names[0]) >= 4 and names[0][0].islower()):
            return None
        near, full = self.near(a)
        near = near - CONTAINERS
        if not full or not near or not near <= self.mine:
            return None
        whole = [n for n in names if n in self.index]
        homes = set.intersection(*(self.index[n] for n in whole)) if whole else set()
        homes = {t for t in homes & self.mine if all(len(n) > 3 and any(n in m for m in self.of_type[t]) for n in names if n not in self.index)}
        fits = {t for t in homes & near if any(n <= len(whole) <= 2 * n for n in self.elements[t])}
        if near <= fits:
            return 'compares the field names %s; its nearest type-naming callers are only the decoders of %s' % (' '.join(names[:5]), ' '.join(sorted(near)))
        if near <= homes and 2 * sum(len(n) >= 3 for n in names) >= len(names):
            return 'compares the names %s, all used by functions of %s, which are its only type-naming callers' % (' '.join(names[:5]), ' '.join(sorted(near)))
        if set(names) <= VOTE_VARIANTS and len(names) >= 5:
            return 'compares the variant letters %s of ValidatorL1VoteAction; reached only from %s' % (' '.join(names), ' '.join(sorted(near)))
        return None

    def bare_rule(self, a):
        found = self.bare(a)
        own = found & self.mine
        if not own:
            return None
        if len(own) >= 10:
            return 'names', 'passes the names of %d action types: decoder of enum Action with its variants inlined' % len(own), ''
        near = self.near(a)[0]
        if not found - own and not near & CONTAINERS and near <= self.mine:
            return 'names', 'passes only the type name ' + ' '.join(sorted(own)[:4]), ''
        if a in self.long:
            for c in self.name_twins:
                s, t = self.long[a], self.long[c]
                if c != a and len(s & t) >= .9 * len(s | t):
                    return 'names', 'passes %s and the same names as %#x, a serializer that passes only action names or is registered here' % (' '.join(sorted(own)), c), ''
        return 'open', 'passes %s beside %s' % (' '.join(sorted(own)[:4]), ' '.join(sorted((found - own) | (near & CONTAINERS))[:4])), ''

    # Decision ---------------------------------------------------------------------------------------------------------
    def run(self):
        b, reg = self.b, self.reg
        self.name_twins = [a for a in self.long if self.bare(a) & self.mine and a not in self.types and reg.get(a, NONE)[:2] == (ME, '')]
        out = {}
        here = {a for a, r in reg.items() if r.component == ME}
        rows = {a for a in set(self.tool.why) | here if a in b.end}
        rows |= {a for a in self.types if self.types[a] & self.mine}
        rows |= {a for a in b.starts if reg.get(a, NONE).component and not reg[a].dependency and a not in rows and b.names[a] and self.visitor(a)}
        for a in rows:
            out[a] = self.one(a)
        # Functions without a window that a counted function calls or holds
        while True:
            counted = {a for a, r in out.items() if r[1]}
            new = {c for a in counted for c in b.callees[a] | b.takes[a] if c not in reg and c not in out}
            if not new:
                break
            for a in new:
                out[a] = self.one(a)
        self.counted = {a for a, r in out.items() if r[1]}
        for a in [a for a in out if a not in reg and out[a][0] in ('undecided', 'other:unowned')]:
            up = b.callers[a] | b.taken[a] | b.slot_users.get(a, set())
            n = len(up & self.counted)
            if n and out[a][0] == 'other:unowned':  # another component's file, but called from here: say so and leave it open
                out[a] = ('undecided', ) + out[a][1:]
            tie = '; '.join('%s: %s' % kv for kv in self.tool.why.get(a, {}).items())[:120]
            out[a] = out[a][:3] + ('%s; %d of %d callers are counted (%s)%s' % (out[a][3], n, len(up), hexes(up), '; ' + tie if tie else ''), ) + out[a][4:]
        self._support(out)
        return out

    def one(self, a):
        """(decision, counted, basis, evidence, what would decide it)"""
        if a in self.ruled:
            return self.ruled[a]
        r, types = self.reg.get(a, NONE), self.types.get(a, set())
        kept = r.component == ME and not r.dependency
        home = self.home.get(a, set())
        if home == {ME}:
            return ME, True, 'location', self.home_text[a], ''
        if types & self.mine:
            own = sorted(types & self.mine)
            how = '; '.join('%s (%s)' % (t, 'settled in the type table' if t in self.settled else 'decoded only inside '
                                         + ' '.join(sorted(self.held[t])[:4])) for t in own[:3])
            return ME, True, 'type', 'derive text names ' + how, ''
        if a in rules.anchors(ME):
            return ME, True, 'anchor', rules.anchors(ME)[a]['what it does'], ''
        if types:
            owners = {self.type_owner(t) for t in types}
            text = 'derive text names %s (held by %s)' % (' '.join(sorted(types)[:3]), ' '.join(sorted(set().union(*(self.held.get(t, set()) for t in types)))[:4]) or 'no type')
            if kept:
                if len(owners) == 1 and '' not in owners and not any(self.held.get(t, set()) & self.mine for t in types):
                    return 'other:' + owners.pop(), True, 'type', text, 'the registry row moves to that owner; until then it stays counted here'
                return ME, True, 'kept', text, ''
            if owners == {ME}:
                return 'undecided', False, 'type', text + '; only action types hold it, but the type table gives it to ' + ' '.join(sorted(
                    {self.table.get(t, ('no owner', ''))[0] or 'no owner' for t in types})), 'the source file that defines the type'
            if len(owners) == 1 and '' not in owners:
                return 'other:' + owners.pop(), False, 'type', text, ''
            return ('other:' + r.component, False, 'type', text, '') if r.component and not r.dependency else (
                'undecided', False, 'type', text, 'the source file or container of the type')
        found = self.bare_rule(a)
        if found and found[0] == 'names':
            return ME, True, 'type-name', found[1], ''
        if kept:
            return ME, True, 'kept', '', ''
        if r.dependency:
            if found:
                return 'undecided', False, 'type-name', found[1], 'a rule for library generics that inline a wrapper around an action type'
            return 'library', False, 'dependency', 'names no first-party type; registered as %s/%s' % (r.component, r.dependency), ''
        if r.component:
            text = self.visitor(a)
            if text:
                return ME, True, 'visitor', text, ''
            near, full = self.near(a)
            text = 'nearest type-naming callers ' + (' '.join(sorted(near)[:4]) or 'none') + ('' if full else ' (walk cut)')
            if len(home) == 1:
                return 'other:' + next(iter(home)), False, 'location', self.home_text[a][:160], ''
            if r.component == 'foundation' and (SHARED.search(self.landed.get(a, ('', ''))[1]) or any(n.startswith('Unvalidated') for n in b_names(self.b, a))):
                return 'other:foundation', False, 'generic', 'container generic; ' + text, ''
            if full and near - CONTAINERS and near <= self.mine | CONTAINERS:
                return 'undecided', False, 'callers', text + '; owner on main stays: ' + r.component, 'the name of the type it decodes or writes (a matched source with that name, or its table of names)'
            return 'other:' + r.component, False, 'registered', text + '; no evidence for action-wire beyond a lead', ''
        if len(home) == 1:
            return 'other:' + next(iter(home)), False, 'location', self.home_text[a][:160], ''
        crates = {p for p, _, _ in self.b.locations[a]}
        if not crates and self.visitor(a):
            return ME, True, 'visitor', self.visitor(a), ''
        if found:
            return 'undecided', False, 'type-name', found[1], 'a compiled source that names the function'
        if crates and not self.b.first_party(a) and all('/z_vendor/' in p or '/z_forks/' in p for p in crates) and not any('serde' in p for p in crates):
            return 'library', False, 'location', 'only library Locations ' + ' '.join(sorted(p.split('/src/')[0].rsplit('/', 1)[-1] for p in crates)), ''
        first = sorted({p for p, _, _ in self.b.first_party(a)})
        if any(not re.match(rules.UTILITY, p) for p in first):
            return 'other:unowned', False, 'location', ' '.join(first[:5]), 'which of these files is its own: they are inlined in several components'
        return 'undecided', False, 'no owner', ('only Locations of utility files: ' + ' '.join(first[:4])) if first else 'names no type and holds no first-party Location', \
            'a compiled source that equals the body, or the owner of its callers'

    def _support(self, out):
        """What supports each function that is kept only because main registers it here."""
        b, kept = self.b, [a for a, r in out.items() if r[2] == 'kept']
        mine = {a for a in out if out[a][1]}
        strong = {a for a in mine if out[a][2] in ('location', 'type', 'anchor', 'type-name', 'visitor')}
        said = {}
        for a in kept:
            tier = self.tool.tier.get(a)
            text = out[a][3]
            if tier in ('own', 'inside'):
                said[a] = 'binary', '; '.join('%s: %s' % kv for kv in self.tool.why[a].items() if rules.RULES[kv[0]][0] != 'lead')[:200]
            elif self.visitor(a):
                said[a] = 'binary', self.visitor(a)
            elif text:
                said[a] = 'binary', text
            elif self.landed.get(a, ('', ''))[0]:
                said[a] = 'landed match', 'the landed match %s is compiled from code of %s' % (self.reg[a].id, self.landed[a][0])
        reach = {a: a for a in strong | set(said)}
        queue = collections.deque(sorted(reach))
        while queue:
            x = queue.popleft()
            for c in sorted(b.callers[x] | b.taken[x] | b.callees[x] | b.takes[x]):
                if c in mine and c not in reach and self.reg.get(c, NONE)[:2] == (ME, ''):
                    reach[c] = x
                    said[c] = 'neighbour', 'calls or is called by %#x, which has evidence' % x
                    queue.append(c)
        for a in kept:
            how, text = said.get(a, ('open', 'no name, Location or call links it to an action type'))
            what = 'the type in the source of its landed match, or a caller that names one' if how == 'open' else ''
            near, full = self.near(a)
            owners = {self.type_owner(t) for t in near} if not near & CONTAINERS else set()
            if how != 'binary' and full and len(owners) == 1 and owners.isdisjoint({ME, ''}):
                how, text = 'points elsewhere', 'its only type-naming callers are %s (%s)%s' % (' '.join(sorted(near)[:4]), owners.pop(), '; ' + text if how != 'open' else '')
                what = 'the name of its own type: a caller shows a use, not an owner'
            out[a] = (ME, True, 'kept: ' + how, text, what)


def b_names(b, a):
    return b.names[a]


# Registry ---------------------------------------------------------------------------------------------------------------
def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    for windows in [index.get('windows', [])] + [json.loads((ROOT / s).read_text())['windows'] for s in index['shards']]:
        for w in windows:
            if w['target'] == 'node115':
                yield w


def label_type(label, mine):
    """The action-wire type that a label names, and whether the label is about a container generic."""
    words = [w for w in re.findall(r'[A-Z][A-Za-z0-9]+', label)]
    hit = [w for w in words if w in mine or w == 'Action']
    return hit[0] if hit else ''


def states(windows, starts, ends):
    """Compare state of the chosen windows, with tools/byte_progress.py on the evidence files as they are."""
    image, files, records, out = scan.Image(), {}, {}, {}
    for w in windows:
        a = w['start']
        if a not in starts:
            continue
        if w['end'] != ends[a] or w.get('comparison_mode') == 'extent-mismatch':
            out[a] = 'extent-differs'
            continue
        s = w['source']
        if s['path'] not in files:
            raw = (ROOT / s['path']).read_bytes()
            files[s['path']] = bytes.fromhex(raw.decode()) if s['encoding'] == 'hex' else raw
        body = files[s['path']][s.get('offset', 0):s.get('offset', 0) + s.get('length', w['end'] - a)]
        if hashlib.sha256(body).hexdigest() != s['body_sha256']:
            raise SystemExit('source body digest of %#x differs' % a)
        ref, rows = w.get('relocations'), []
        if ref:
            if ref['path'] not in records:
                records[ref['path']] = json.loads((ROOT / ref['path']).read_text())
            rows = records[ref['path']]
            for key in ref['pointer']:
                rows = rows[key]
        r = bp.compare(body, image.read('.text', a, w['end'] - a), [rows] if isinstance(rows, dict) else rows)
        out[a] = 'raw-equal' if r['raw_equal'] else 'equal-outside-fields' if r['relocation_qualified'] else 'differs'
    return out


# Tables -----------------------------------------------------------------------------------------------------------------
def table(b, reg, out):
    rows = []
    for a in sorted(out):
        decision, counted, basis, evidence, need = out[a]
        r = reg.get(a, NONE)
        rows.append(('%#x' % a, '%#x' % b.end[a], str(b.size[a]), decision, 'yes' if counted else 'no', basis, re.sub(r'\s+', ' ', evidence), need,
                     r.component, r.dependency, r.id, r.window))
    return rows


def dump(rows, head=COLUMNS):
    return ''.join('\t'.join(r) + '\n' for r in [tuple(head)] + list(rows))


def to_match(rows):
    """Counted functions whose body has no equal source yet, largest first."""
    return sorted((r for r in rows if r[4] == 'yes' and r[11] not in ('raw-equal', 'equal-outside-fields')), key=lambda r: (-int(r[2]), r[0]))


def undecided(rows):
    return sorted((r for r in rows if r[3] == 'undecided' or r[5] in ('kept: open', 'kept: points elsewhere')), key=lambda r: (-int(r[2]), r[0]))


def moves(rows):
    """Counted functions whose registry row has another owner or a dependency tag, and rows here that belong elsewhere."""
    return [r for r in rows if r[4] == 'yes' and r[8] and ((r[8], r[9]) != (ME, '') or r[3] != ME)]


def closed(evidence):
    m = re.search(r'(\d+) of (\d+) callers are counted', evidence)
    return bool(m) and m[1] == m[2] != '0'


def summary(rows, d):
    counted = [r for r in rows if r[4] == 'yes']
    tally = lambda rs: {'functions': len(rs), 'bytes': sum(int(r[2]) for r in rs)}  # noqa: E731
    group = lambda rs, f: {k: tally([r for r in rs if f(r) == k]) for k in sorted({f(r) for r in rs})}  # noqa: E731
    where = lambda r: 'no window' if not r[8] else r[8] + ('/' + r[9] if r[9] else '')  # noqa: E731
    return {'target_sha256': scan.SHA, 'component': ME, 'issue': 3912, 'rows': len(rows), 'total_function_windows': tally(counted),
            'raw_equal_bodies': sum(r[11] == 'raw-equal' for r in counted), 'normalized_only_bodies': sum(r[11] == 'equal-outside-fields' for r in counted),
            'not_matched': tally(to_match(rows)), 'counted_by_basis': group(counted, lambda r: r[5]), 'counted_by_registry_owner': group(counted, where),
            'not_counted_by_decision': group([r for r in rows if r[4] == 'no'], lambda r: r[3]),
            'undecided_by_registry_owner': group([r for r in rows if r[3] == 'undecided'], where),
            'registered_here_first_party': tally([r for r in rows if (r[8], r[9]) == (ME, '')]),
            'registered_here_and_belongs_elsewhere': tally([r for r in rows if (r[8], r[9]) == (ME, '') and r[3] != ME]),
            'registered_here_without_a_candidate_rule': group([r for r in rows if (r[8], r[9]) == (ME, '') and int(r[0], 16) not in d.tool.why], lambda r: r[5]),
            'undecided_without_a_window': {'all': tally([r for r in rows if r[3] == 'undecided' and not r[8]]),
                                           'called_only_by_counted_functions': tally([r for r in rows if r[3] == 'undecided' and not r[8] and closed(r[6])])},
            'types_by_containment': sorted(d.part)}


def files(rows, d):
    yield 'action-wire.tsv', dump(rows)
    yield 'to-match.tsv', dump([r[:3] + (r[5], r[8], r[9], r[11], r[6]) for r in to_match(rows)], 'start end bytes basis registered_owner registered_dependency window evidence'.split())
    yield 'equal-outside-fields.tsv', dump([(r[0], r[2], r[8], r[9], r[10]) for r in sorted(rows, key=lambda r: (-int(r[2]), r[0])) if r[4] == 'yes' and r[11] == 'equal-outside-fields'],
                                            'start bytes registered_owner registered_dependency registered_id'.split())
    yield 'undecided.tsv', dump([r[:4] + (r[8], r[9], r[6], r[7]) for r in undecided(rows)], 'start end bytes decision registered_owner registered_dependency evidence would_decide'.split())
    yield 'owner-moves.tsv', dump([r[:3] + (r[8], r[9], r[3], r[5], r[6]) for r in moves(rows)], 'start end bytes registered_owner registered_dependency belongs_to basis evidence'.split())
    yield 'summary.json', json.dumps(summary(rows, d), indent=1) + '\n'


def stored():
    """The registry facts and landed label types that the last --write saw: owner columns of action-wire.tsv, and registry-snapshot.tsv."""
    with (HERE / 'action-wire.tsv').open() as f:
        reg = {int(r['start'], 16): Reg(r['registered_owner'], r['registered_dependency'], r['registered_id'], r['window'])
               for r in csv.DictReader(f, delimiter='\t') if r['registered_owner']}
    landed = {}
    with (HERE / 'registry-snapshot.tsv').open() as f:
        for r in csv.DictReader(f, delimiter='\t'):
            a = int(r['start'], 16)
            if r['registered_callee_without_row']:
                reg[a] = Reg(*(r['registered_callee_without_row'] + '/').split('/')[:2], '', '')
            else:
                landed[a] = r['label_type'], r['label_generic']
    return reg, landed


def main():
    mode = (sys.argv[1:] or ['--help'])[0]
    if mode not in ('--write', '--check', '--drift'):
        return print(__doc__)
    types = type_table()
    if mode == '--drift':
        old, now = stored()[0], {w['start']: (w['component'], w.get('dependency') or '') for w in registry()}
        with (HERE / 'action-wire.tsv').open() as f:
            rows = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}
        moved = [a for a in rows if (old[a][:2] if a in old else ('', '')) != now.get(a, ('', ''))]
        print('table rows whose owner or registration changed:', len(moved), hexes(moved, 20))
        new = [a for a, o in now.items() if o == (ME, '') and a not in rows]
        return print('new first-party windows here that the table does not hold:', len(new), hexes(new, 20))
    b = features.Binary()
    if mode == '--write':
        windows = [w for w in registry() if w['start'] in b.end]
        mine = Decide(b, {}, {}, types).mine
        landed = {w['start']: (label_type(w.get('label') or '', mine), 'container' if SHARED.search(w.get('label') or '') else '') for w in windows}
        landed = {a: (t, 'L1Map' if g else '') for a, (t, g) in landed.items()}
        reg = {w['start']: Reg(w['component'], w.get('dependency') or '', w['id'], '') for w in windows}
        d = Decide(b, reg, landed, types)
        out = d.run()
        st = states(windows, set(out), b.end)
        reg = {a: r._replace(window=st.get(a, '')) for a, r in reg.items()}
        d.reg = reg
        rows = table(b, reg, out)
        snap = [('%#x' % a, *landed[a], '') for a in sorted(out) if any(landed.get(a, ()))]
        beside = {c for a in d.counted for c in b.callees[a] | b.takes[a] if c in reg and c not in out}
        snap += [('%#x' % a, '', '', reg[a].component + ('/' + reg[a].dependency if reg[a].dependency else '')) for a in sorted(beside)]
        (HERE / 'registry-snapshot.tsv').write_text(dump(snap, 'start label_type label_generic registered_callee_without_row'.split()))
        for name, text in files(rows, d):
            (HERE / name).write_text(text)
        print(json.dumps(summary(rows, d), indent=1))
        return
    import checks
    reg, landed = stored()
    checks.run(sys.modules[__name__], b, reg, landed, types)


if __name__ == '__main__':
    main()
