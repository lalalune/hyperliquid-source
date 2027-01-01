#!/usr/bin/env python3
"""Function list of component l1-shared (issue #3914) of node #115, decided from the binary. See README.md.

  l1_shared_inventory.py --write   decide every candidate with the registry as it is now and write the tables (then run measure.py --write)
  l1_shared_inventory.py --check   decide again from the binary and the owners recorded in inventory.tsv; compare; run the corruption controls
  l1_shared_inventory.py --live    report what the registry changed since --write (never fails)
The rules R1 to R7 are those of RE-001-node115-ownership-rules. A function is owned only by strong or probable evidence of its own. The registry is
read for two things: the owner and compare state that the tables show, and to list the functions registered under l1-shared without such evidence
(undecided, on-hold.tsv). The node is read as data and never run. New code, MIT.
"""
import csv, fnmatch, gzip, json, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import bodykeys, features, shapes, spec  # noqa: E402,E401

W = ROOT / 'research/work-items'
OWNER_TABLES = W / 'RE-001-node115-function-owners'
COLUMNS = 'start bytes decision rule strength found_by evidence owner_on_main compare_state'.split()
MINE = set(spec.ROOTS) | set(spec.HELD)
hexes = lambda s, n=4: ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')  # noqa: E731


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def read(name):
    return table(HERE / name)


def text(columns, rows):
    return '\t'.join(columns) + '\n' + ''.join('\t'.join(' '.join(str(v).split()) for v in r) + '\n' for r in rows)


class Facts:
    """What the binary shows about types, keys and arguments, beyond features.Binary."""

    def __init__(self, b, keys=spec.KEYS):
        self.b = b
        self.derive = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        self.known = set().union(*self.derive.values()) | {r['type'] for r in table(OWNER_TABLES / 'type-owners.tsv')}
        self.lea = {r.start: [x[2] for x in r.refs if x[1] == 'lea' and b.image.inside('.rodata', x[2], 16)] for r in b.rows}
        self.keys = {t: {a for a in b.starts for ks in sets if all(self.key(a, k) for k in ks)} for t, sets in keys.items()}
        self.maps = {}

    def key(self, a, k):
        """Does the function hold this field name: as text it takes the address of, as a MessagePack short string, as a stored 3-byte value, or in parts?"""
        im, kb = self.b.image, k.encode()
        for t in self.lea[a]:
            if im.read('.rodata', t, min(len(kb), 16)) == kb[:16] and (len(kb) <= 16 or im.read('.rodata', t, len(kb)) == kb):
                return True
        code = im.read('.text', a, self.b.size[a])
        if len(kb) <= 31 and bytes([0xA0 + len(kb)]) + kb in code:
            return True
        if len(kb) == 3:
            return bool(re.search(rb'\x66[ABC]?\xc7[\x00-\xff]{2}' + re.escape(kb[:2]), code) and re.search(rb'\xc6\x44[\x00-\xff]\x02' + re.escape(kb[2:]), code)) \
                or 'b:' + k in self.b.row[a].pieces or 'b:?' + k[1:] in self.b.row[a].pieces and self.first(code, kb[0]) \
                or 'c:' + k in self.b.row[a].pieces
        found = [t for t in self.b.row[a].pieces if t[:3] != 'b:?' or t[3:] != k[1:] or self.first(code, kb[0])]
        return bodykeys.covered(found, k)

    @staticmethod
    def first(code, letter):
        """A switch on the first letter: cmp al or r32 with it, or a jump table (any letter then)."""
        return bool(re.search(rb'(?:\x3c|\x83[\xf8-\xff]|\x80[\x38-\x3f\xf8-\xff])' + re.escape(bytes([letter])), code)) or b'\x48\x63' in code

    def up(self, a):
        return self.b.callers[a] | self.b.taken[a] | self.b.slot_users.get(a, set())

    def files(self, a, mine):
        return sorted({x[0] for x in self.b.first_party(a) if (x[0] in spec.FILES) == mine and not (not mine and re.match(spec.UTILITY, x[0]))})

    def rings(self, a):
        if a not in self.maps:
            self.maps[a] = shapes.rings(self.b.image, a, self.b.size[a])
        return self.maps[a]

    def pair(self, a, arg):
        """Row sizes of the maps that the body walks at +0 and +0x20 of one argument: the layout of ValueState."""
        return [{s for n, at, s in self.rings(a) if (n, at) == (arg, x)} for x in (0, 0x20)]

    def test(self, a, check):
        """One condition of decisions.tsv, tested in the binary. README.md lists the kinds."""
        kind, _, v = check.partition(':')
        b, im, numbers = self.b, self.b.image, lambda s: {int(x, 16) for x in s.split(',')}
        if kind == 'derive':
            return v in self.derive[a]
        if kind == 'name':
            return v in b.names[a]
        if kind == 'letters':
            # Names of one letter come from a window of some instructions: a T beside `Time` and an i beside a longer text are not keys.
            seen = {n for n in (*b.names[a], *b.row[a].inline) if len(n) == 1}
            return seen - ({'T'} if 'Time' in b.names[a] else set()) - ({'i'} if 'in' in b.names[a] else set()) == set(v.split(',')) and not self.derive[a]
        if kind == 'size':
            return b.size[a] == int(v)
        if kind == 'callers-owned':
            return bool(self.up(a)) and self.up(a) <= self.keys['UniqueKeyState']
        if kind == 'holds':
            return all(self.key(a, k) for k in v.split(','))
        if kind == 'callers':
            return self.up(a) == numbers(v)
        if kind == 'calls-with':
            return numbers(v) <= self.up(a)
        if kind == 'called-by':
            return bool(numbers(v) & self.up(a))
        if kind == 'calls':
            return int(v, 16) in b.callees[a]
        if kind == 'only-through':
            seen, queue = {a}, [a]
            while queue:
                for c in self.up(queue.pop()) - seen - {int(v, 16)}:
                    if len(seen) > 6 or not self.up(c):
                        return False
                    seen.add(c)
                    queue.append(c)
            return True
        if kind == 'result-of':
            return bool(self.up(a)) and all(self.hands(c, int(v, 16), a) for c in self.up(a))
        if kind == 'location':
            return any(v in x[0] for x in b.locations[a])
        if kind == 'no-own-location':
            return not self.files(a, True)
        if kind == 'code':
            return bool(re.search(v, shapes.text(im, a, b.size[a]), re.M))
        if kind == 'map':
            place, _, size = v.partition('/')
            n, at = place.split('@')
            got = [s for m, x, s in self.rings(a) if (m, x) == (int(n), int(at, 16))]
            return any(int(size) in s for s in got) if size else bool(got)
        if kind == 'maps-of':
            w = int(v, 16)
            mine, other = self.pair(a, 0), self.pair(w, 1)
            return {'vks', 'hvs'} <= {k for k in ('vks', 'hvs') if self.key(w, k)} and all(mine) and all(
                set().union(*other[k]) <= set().union(*mine[k]) and bool(set().union(*mine[k])) == bool(set().union(*other[k])) for k in (0, 1))
        offsets, passed = shapes.uses(im, a, b.size[a])
        if kind == 'at':
            n, _, where = v.partition(':')
            return numbers(where) <= offsets[int(n)]
        if kind == 'hands-on':
            n, at = v.split('+')
            return any((m, x) == (int(n), int(at, 16)) for s in passed.values() for _, m, x in s)
        if kind == 'gives':
            to, _, pair = v.partition(':')
            k, n = pair.split('=')
            return (int(k), int(n), 0) in passed.get(int(to, 16), ())
        raise ValueError(check)

    def hands(self, c, first, then):
        """In c, is every call of `then` preceded by a call of `first` whose result (rax) becomes the second argument?"""
        im, last, moved, good = self.b.image, None, False, []
        for i in shapes.code(im, c, self.b.size[c]):
            if i.mnemonic == 'call':
                o = i.operands[0]
                to = o.imm if o.type == shapes.X.X86_OP_IMM else im.relative.get(i.address + i.size + o.mem.disp) if o.type == shapes.X.X86_OP_MEM and o.mem.base == shapes.X.X86_REG_RIP else None
                if to == then:
                    good.append(last == first and moved)
                last, moved = to, False
            elif i.mnemonic == 'mov' and i.op_str == 'rsi, rax':
                moved = True
        return bool(good) and all(good)


def hand():
    return {int(a, 16): r for r in read('decisions.tsv') for a in r['starts'].split()}


def packet_evidence():
    """start -> what earlier l1-shared packets say about a function that no rule finds."""
    out = {}
    for r in table(W / 'RE-001-i3914-l1-shared-denominator/inventory.tsv'):
        out[int(r['start'], 16)] = '%s, owner table %s %s' % (r['state'], r['owner_class'], r['owner'] or 'none')
    for r in table(W / 'RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv'):
        if r['owner'] == 'l1-shared':
            out[int(r['start_va'], 16)] = r['grade'] + ': ' + r['reason']
    return out


def patterns():
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    return [(p, c['id']) for c in components for p in c['patterns']]


def component(path, rules):
    return max(((len(p), c) for p, c in rules if fnmatch.fnmatch(path.replace('/src/', '/', 1), p)), default=(0, ''))[1]


def decide(b, facts, owners, hands, packets):
    """start -> (decision, rule, strength, found by, evidence). `owners`: start -> 'component' or 'component/dependency'."""
    out, bad = {}, []

    def put(a, decision, rule, strength, how, said):
        out.setdefault(a, (decision, rule, strength, how, ' '.join(said.split())))
    for a, r in hands.items():
        failed = [c for c in r['checks'].split() if a not in b.end or not facts.test(a, c)]
        if failed:
            bad.append('%#x fails %s' % (a, ' '.join(failed)))
        put(a, r['decision'], r['rule'], r['strength'], 'by-hand', r['reason'] + (' [tested: %s]' % r['checks'] if r['checks'] else ' [not tested]'))
    grade = lambda types: 'strong' if types & (set(spec.ROOTS) - {'ValidatorHardPolicy'}) else 'probable'  # noqa: E731
    for a in b.starts:
        named = facts.derive[a] & MINE
        if named:
            put(a, 'owned', 'R1', grade(named), 'derive-text', 'derive text names ' + ' '.join(sorted(named)))
    for t, starts in facts.keys.items():
        for a in sorted(starts):
            put(a, 'owned', 'R1', grade({t}), 'keys', 'stores or compares the field names of %s: %s' % (t, ' '.join(spec.KEYS[t][0])))
    for a in b.starts:
        mine = facts.files(a, True)
        if mine:
            other = facts.files(a, False)
            put(a, 'owned', 'R5a', 'probable' if other or set(mine) <= spec.PROBABLE_FILES else 'strong', 'location',
                ' '.join('%s:%d' % x[:2] for x in b.locations[a] if x[0] in spec.FILES) + (' beside ' + ' '.join(other) if other else ''))
        bare = MINE.intersection(b.names[a])
        if bare and len(bare) >= len(facts.known.intersection(b.names[a]) - MINE):
            put(a, 'owned', 'R1', grade(bare), 'type-name', 'passes the type name ' + ' '.join(sorted(bare)))
    for a, o in owners.items():
        if o == 'l1-shared' and a not in out:
            put(a, 'undecided', 'R7', 'weak', 'registered', 'registered under l1-shared, and nothing in the body shows an owner; a type, key set, receiver or Location would decide it. Earlier packets: %s. '
                'Reached from %s' % (packets.get(a, 'nothing'), hexes(facts.up(a)) or 'no direct reference'))
    # Reached only from the functions found so far
    counted = {a for a, v in out.items() if v[0] == 'owned'}
    foreign = {a for a in b.starts if a not in counted and (facts.derive[a] or facts.files(a, False))}
    dead, tried = set(), set()

    def only(a):
        seen, queue, hit = {a}, [a], set()
        while queue:
            x = queue.pop()
            if not facts.up(x) or (b.slots.get(x) and not b.slot_users.get(x)):
                return None
            for c in facts.up(x):
                if c in counted:
                    hit.add(c)
                elif c in foreign or c in dead or len(seen) > 60:
                    return None
                elif c not in seen:
                    seen.add(c)
                    queue.append(c)
        return hit
    todo = {c for a in counted for c in b.callees[a] | b.takes[a]}
    for head, slots in b.tables.items():
        if b.data_users[head] & counted:
            todo |= slots
    while todo:
        a = min(todo)
        todo.remove(a)
        if a in tried or a in counted or a in foreign:
            continue
        tried.add(a)
        hit = only(a)
        if not hit:
            dead.add(a)
            continue
        todo |= b.callees[a] | b.takes[a]
        o, text = owners.get(a), 'names no l1-shared type or file; reached only from ' + hexes(hit)
        if o is None:
            put(a, 'undecided', 'R7', 'weak', 'reached-only', text + '; no window. A type, key set or Location of its own would decide it')
        else:
            put(a, 'library' if '/' in o else 'other:' + o, 'R7', 'weak', 'reached-only', text + '; keeps the owner it has')
    for a, o in owners.items():
        if o.startswith('l1-shared') and a not in out:
            put(a, 'library', 'R2', 'weak', 'tagged-on-main', 'dependency row of l1-shared; names no l1-shared type or file')
    # Without a window: every function that uses an owned one, and every function within three places of one
    near = {b.starts[k] for i, a in enumerate(b.starts) if a in counted for k in range(max(0, i - 3), min(len(b.starts), i + 4))}
    owner_of_type = {r['type']: r['owner'].removeprefix('component:') for r in table(OWNER_TABLES / 'type-owners.tsv')}
    rules = patterns()
    for a in b.starts:
        if a in out or a in owners:
            continue
        used = (b.callees[a] | b.takes[a]) & counted
        if not used and a not in near:
            continue
        where = 'uses the owned ' + hexes(used, 2) if used else 'stands within three places of an owned function'
        files = {component(f, rules) for f in facts.files(a, False)} - {''}
        types = {owner_of_type.get(t, '') for t in facts.derive[a]} - {''}
        how = 'user' if used else 'neighbour'
        if len(types) == 1:
            put(a, 'other:' + min(types), 'R1', 'probable', how, 'no window; %s; its derive text names %s' % (where, ' '.join(sorted(facts.derive[a])[:4])))
        elif len(files) == 1 and not types:
            put(a, 'other:' + min(files), 'R5a', 'probable', how, 'no window; %s; its Locations are in %s' % (where, ' '.join(facts.files(a, False)[:4])))
        elif files or types:
            put(a, 'other:several', 'R5a', 'weak', how, 'no window; %s; its Locations are in %s, none of l1-shared' % (where, ' '.join(facts.files(a, False)[:4])))
        else:
            put(a, 'undecided', 'R7', 'weak', how, 'no window; %s; no type and no first-party Location. A type, key set, receiver or Location would decide it' % where)
    return out, bad


# ---- registry -------------------------------------------------------------------------------------------------------------------------------

def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    out = {}
    for path in [None] + index['shards']:
        for w in (index['windows'] if path is None else json.loads((ROOT / path).read_text())['windows']):
            if w.get('target') == 'node115':
                out[w['start']] = w
    return out, index


def owner_of(w):
    return w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')


def states(windows, index):
    """The verdict of tools/byte_progress.py on these windows only."""
    import byte_progress

    def paths(v):
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            yield from paths(x)
        if isinstance(v, str) and v in index['evidence_sha256']:
            yield v
    wanted = {p for w in windows for p in paths({k: v for k, v in w.items() if k != 'prior_candidate'})}
    small = {k: v for k, v in index.items() if k not in ('windows', 'shards', 'data_windows', 'evidence_sha256')}
    small.update(windows=windows, evidence_sha256={p: index['evidence_sha256'][p] for p in sorted(wanted)})
    path = ROOT / 'work/l1-shared-binary-inventory/windows.json'
    path.write_text(json.dumps(small, sort_keys=True))
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    full, empty = byte_progress.load_registry, {'schema_version': 1, 'windows': [], 'data_windows': [], 'evidence_sha256': {}, 'targets': {}}
    byte_progress.load_registry = lambda root, p='': full(root, p) if 'data-windows' not in str(p) else empty
    try:
        rows = byte_progress.load_coverage(ROOT, str(path.relative_to(ROOT)), components)['windows']
    finally:
        byte_progress.load_registry = full
        path.unlink()
    return {r['start']: 'raw-equal' if r['raw_equal'] else 'relocation-qualified' if r['relocation_qualified'] else 'unmatched' for r in rows}


def owner_table():
    """owners.tsv.gz with the rows of owners-patch.tsv in place of the old ones, as its README says."""
    lines = gzip.decompress((OWNER_TABLES / 'owners.tsv.gz').read_bytes()).decode().splitlines()
    rows = {r['start_va']: r for r in csv.DictReader(lines, delimiter='\t', quoting=csv.QUOTE_NONE)}
    return [*{**rows, **{r['start_va']: r for r in table(OWNER_TABLES / 'owners-patch.tsv')}}.values()]


# ---- tables ---------------------------------------------------------------------------------------------------------------------------------

def counted(r):
    return r['decision'] == 'owned'


def held(r):
    """Registered under l1-shared without evidence of its own: not counted, and the gate waits for a decision."""
    return r['decision'] == 'undecided' and r['owner_on_main'] == 'l1-shared'


def settled():
    """Starts that the session of the four other lists agreed to be l1-shared and moves itself (peer-yes.tsv)."""
    return {r['start'] for r in read('peer-yes.tsv')}


def moves(rows, agreed=None):
    """Owner changes that strong or probable evidence asks for. 

    `now`: may be moved here. `peer`: needs the yes of the session that owns the other side. `agreed`: that session has said yes and moves the row itself.
    `waits`: the type table on main names another owner for the type and has not been corrected; the row stays where it is until it is."""
    agreed = settled() if agreed is None else agreed
    for r in rows:
        o, d = r['owner_on_main'], r['decision']
        to = 'l1-shared' if d == 'owned' else d.partition(':')[2]
        if not o or not to or o == to or r['strength'] == 'weak' or (d != 'owned' and o != 'l1-shared'):
            continue
        peer = {o.split('/')[0], to.split('/')[0]} & spec.PEER
        waits = any(re.search(r'\b' + re.escape(t) + r'\b', r['evidence']) for t in spec.UNPUBLISHED)
        scope = 'waits' if waits else 'agreed' if r['start'] in agreed else 'peer' if peer else 'now'
        yield [r['start'], r['bytes'], o, to, scope, r['rule'], r['strength'], r['evidence']]


def tables(rows, agreed=None):
    """The tables that follow from inventory.tsv."""
    pick = lambda want, cols: text(cols, [[r[c] for c in cols] for r in rows if want(r)])  # noqa: E731
    matched = ('raw-equal', 'relocation-qualified')
    return {'moves.tsv': text('start bytes owner_on_main proposed scope rule strength evidence'.split(), moves(rows, agreed)),
            'on-hold.tsv': pick(held, 'start bytes rule evidence compare_state'.split()),
            'undecided.tsv': pick(lambda r: r['decision'] == 'undecided' and not held(r), 'start bytes found_by owner_on_main compare_state evidence'.split()),
            'open.tsv': pick(lambda r: counted(r) and r['compare_state'] not in matched, 'start bytes rule strength owner_on_main compare_state evidence'.split())}


def tally(rows, key):
    out = {}
    for r in rows:
        x = out.setdefault(r[key] or 'none', {'functions': 0, 'bytes': 0})
        x['functions'] += 1
        x['bytes'] += int(r['bytes'])
    return dict(sorted(out.items()))


def summarize(rows, agreed=None):
    mine = [r for r in rows if counted(r)]
    size = lambda s: {'functions': len(s), 'bytes': sum(int(r['bytes']) for r in s)}  # noqa: E731
    change = [dict(bytes=r[1], scope=r[4], pair=r[2] + ' -> ' + r[3]) for r in moves(rows, agreed)]
    return {'candidates': len(rows), 'owned': size(mine), 'owned_by_strength': tally(mine, 'strength'), 'owned_by_rule': tally(mine, 'rule'), 'owned_by_state': tally(mine, 'compare_state'),
            'owned_by_owner_on_main': tally(mine, 'owner_on_main'), 'registered_under_l1_shared': size([r for r in rows if r['owner_on_main'] == 'l1-shared']),
            'on_hold': size([r for r in rows if held(r)]), 'undecided': size([r for r in rows if r['decision'] == 'undecided' and not held(r)]),
            'undecided_by_how': tally([r for r in rows if r['decision'] == 'undecided' and not held(r)], 'found_by'),
            'moves': {s: tally([c for c in change if c['scope'] == s], 'pair') for s in ('now', 'waits', 'agreed', 'peer')}}


def differences(rows):
    """Functions that effects.tsv of the ownership rules gives to l1-shared by strong or probable evidence and this table does not own, and the reverse."""
    ruled = {r['address']: r for r in table(W / 'RE-001-node115-ownership-rules/effects.tsv')}
    here = {r['start'] for r in rows if counted(r)}
    there = {a for a, r in ruled.items() if r['owner_under_rules'] == 'l1-shared' and r['strength'] != 'weak'}
    return here - there, there - here


def write():
    b = features.Binary()
    facts = Facts(b)
    windows, index = registry()
    owners = {a: owner_of(w) for a, w in windows.items()}
    out, bad = decide(b, facts, owners, hand(), packet_evidence())
    if bad:
        raise SystemExit('\n'.join(bad))
    mine = [windows[a] for a, v in out.items() if a in windows and (v[0] == 'owned' or owners[a].startswith('l1-shared'))]
    if any(w['end'] != b.end[w['start']] for w in mine):
        raise SystemExit('a window is not one whole function')
    state = states(mine, index)
    rows = [['%#x' % a, b.size[a], *out[a], owners.get(a, ''), state.get(a, '' if a in windows else 'none')] for a in sorted(out)]
    (HERE / 'inventory.tsv').write_text(text(COLUMNS, rows))
    # What --check sees when it knows the owners in the table only: functions near an owned one that have a window of another owner.
    again, _ = decide(b, facts, {a: o for a, o in owners.items() if a in out}, hand(), packet_evidence())
    (HERE / 'registered-near.tsv').write_text(text('start bytes owner_on_main'.split(), [['%#x' % a, b.size[a], owners[a]] for a in sorted(again) if a not in out]))
    rows = read('inventory.tsv')
    for name, t in tables(rows).items():
        (HERE / name).write_text(t)
    said = {r['start']: r['evidence'] for r in rows}
    here, there = differences(rows)
    (HERE / 'differences.tsv').write_text(text(['start', 'side', 'evidence'], [[a, 'owned here' if a in here else 'owned in effects.tsv', said.get(a, 'not in the table')]
                                                                              for a in sorted(here | there, key=lambda x: int(x, 16))]))
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    s = {'target_sha256': features.scan.SHA, 'issue': 3914, 'component': 'l1-shared', 'registry_commit': head, 'functions_in_text': len(b.starts), **summarize(rows)}
    (HERE / 'summary.json').write_text(json.dumps(s, indent=1, sort_keys=True) + '\n')
    print(json.dumps(s, indent=1, sort_keys=True))


def live():
    windows, _ = registry()
    now = {'%#x' % a: owner_of(w) for a, w in windows.items()}
    rows = read('inventory.tsv')
    print('owner changed:', *('%s %s -> %s;' % (r['start'], r['owner_on_main'] or 'none', now.get(r['start'], 'none')) for r in rows if r['owner_on_main'] != now.get(r['start'], '')))
    print('registered under l1-shared, not in the table:', *(a for a, o in now.items() if o.startswith('l1-shared') and a not in {r['start'] for r in rows}))
    print('owned, still without a window:', *(r['start'] for r in rows if counted(r) and r['start'] not in now))


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        import checks
        checks.main()
    else:
        mode = {'--write': write, '--live': live}.get(sys.argv[1] if len(sys.argv) == 2 else '')
        if not mode:
            raise SystemExit(__doc__)
        mode()
