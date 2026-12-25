#!/usr/bin/env python3
"""Function list of component l1-shared (issue #3914) of node #115, decided from the binary. See README.md.

  l1_shared_inventory.py --write   decide every candidate with the registry as it is now, measure the owned functions, write the tables
  l1_shared_inventory.py --check   decide again from the binary and the owners recorded in inventory.tsv; compare; run the corruption controls
  l1_shared_inventory.py --live    report what the registry changed since --write (never fails)
The node is read as data and never run. The rules do not use the registry. Its owner column is used for two things only: a function registered
under l1-shared without a dependency tag that no rule finds keeps its owner (rule owner-on-main, counted apart), and a function that the binary
does not tie to l1-shared keeps the owner it has.
"""
import bisect, collections, copy, csv, fnmatch, gzip, json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import features  # noqa: E402
import spec  # noqa: E402

W = ROOT / 'research/work-items'
OWNER_TABLES = W / 'RE-001-node115-function-owners'
UNWIND = 'RE-002-node115-unwind-comparison', 'RE-002-i11364-build-variants'
COLUMNS = 'start bytes decision counted rule evidence registry_owner compare'.split()
MEASURE = 'start bytes fde lsda unwind unwind_source rodata rodata_open relro relro_open targets targets_open indirect'.split()
MINE = set(spec.ROOTS) | set(spec.HELD)
hexes = lambda s, n=4: ' '.join('%#x' % x for x in sorted(s)[:n]) + (' and %d more' % (len(s) - n) if len(s) > n else '')  # noqa: E731


def table(path):
    with Path(path).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def dump(path, rows, columns):
    with (HERE / path).open('w') as f:
        for r in [dict(zip(columns, columns)), *rows]:
            f.write('\t'.join(' '.join(str(r[c]).split()) for c in columns) + '\n')


class Facts:
    """What the binary shows about types and keys, beyond features.Binary."""

    def __init__(self, b, keys=spec.KEYS):
        self.b = b
        self.derive = {a: {t.split('::')[0] for t in v} for a, v in b.types.items()}
        self.known = set().union(*self.derive.values()) | {r['type'] for r in table(OWNER_TABLES / 'type-owners.tsv')}
        self.lea = {r.start: [x[2] for x in r.refs if x[1] == 'lea' and b.image.inside('.rodata', x[2], 16)] for r in b.rows}
        self.keys = {t: {a for a in b.starts if all(self.key(a, k) for k in ks)} for t, ks in keys.items()}

    def key(self, a, k):
        """Does the function hold this field name: as text it takes the address of, as a MessagePack short string, or as a stored 3-byte value?"""
        im, kb = self.b.image, k.encode()
        for t in self.lea[a]:
            if im.read('.rodata', t, min(len(kb), 16)) == kb[:16] and (len(kb) <= 16 or im.read('.rodata', t, len(kb)) == kb):
                return True
        code = im.read('.text', a, self.b.size[a])
        if len(kb) <= 31 and bytes([0xA0 + len(kb)]) + kb in code:
            return True
        return bool(len(kb) == 3 and re.search(rb'\x66[ABC]?\xc7[\x00-\xff]{2}' + re.escape(kb[:2]), code)
                    and re.search(rb'\xc6\x44[\x00-\xff]\x02' + re.escape(kb[2:]), code))

    def up(self, a):
        return self.b.callers[a] | self.b.taken[a] | self.b.slot_users.get(a, set())

    def files(self, a, mine):
        return sorted({x[0] for x in self.b.first_party(a) if (x[0] in spec.FILES) == mine and not (not mine and re.match(spec.UTILITY, x[0]))})

    def test(self, a, check):
        """One condition of decisions.tsv, tested in the binary."""
        kind, _, v = check.partition(':')
        if kind == 'derive':
            return v in self.derive[a]
        if kind == 'name':
            return v in self.b.names[a]
        if kind == 'holds':
            return all(self.key(a, k) for k in v.split(','))
        if kind == 'callers':
            return self.up(a) == {int(x, 16) for x in v.split(',')}
        if kind == 'called-by':
            return int(v, 16) in self.up(a)
        if kind == 'calls':
            return int(v, 16) in self.b.callees[a]
        if kind == 'location':
            return any(v in x[0] for x in self.b.locations[a])
        if kind == 'no-own-location':
            return not self.files(a, True)
        raise ValueError(check)


def hand():
    return {int(r['start'], 16): r for r in table(HERE / 'decisions.tsv')}


def packet_evidence():
    """start -> what earlier l1-shared packets say about a function that no rule finds."""
    out = {}
    for r in table(W / 'RE-001-i3914-l1-shared-denominator/inventory.tsv'):
        out[int(r['start'], 16)] = '%s, owner table %s %s' % (r['state'], r['owner_class'], r['owner'] or 'none')
    for r in table(W / 'RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv'):
        if r['owner'] == 'l1-shared':
            out[int(r['start_va'], 16)] = r['grade'] + ': ' + r['reason']
    return out


def decide(b, facts, owners, hands, packets):
    """start -> (decision, counted, rule, evidence). `owners`: start -> 'component' or 'component/dependency'."""
    out, bad = {}, []

    def put(a, decision, rule, text):
        out.setdefault(a, (decision, 'yes' if decision == 'owned' else 'no', rule, ' '.join(text.split())))
    for a, r in hands.items():
        failed = [c for c in r['checks'].split() if a not in b.end or not facts.test(a, c)]
        if failed:
            bad.append('%#x fails %s' % (a, ' '.join(failed)))
        put(a, r['decision'], 'by-hand', r['reason'] + (' [tested: %s]' % r['checks'] if r['checks'] else ' [not tested]'))
    for a in b.starts:
        named = facts.derive[a] & MINE
        if named:
            put(a, 'owned', 'derive-text' if named & set(spec.ROOTS) else 'derive-text-held', 'derive text names ' + ' '.join(sorted(named)))
    for t, starts in facts.keys.items():
        for a in sorted(starts):
            put(a, 'owned', 'keys' if t in spec.ROOTS else 'keys-held', 'holds the field names of %s: %s' % (t, ' '.join(spec.KEYS[t])))
    for a in b.starts:
        if facts.files(a, True):
            other = facts.files(a, False)
            put(a, 'owned', 'location', ' '.join('%s:%d' % x[:2] for x in b.locations[a] if x[0] in spec.FILES) + (' beside ' + ' '.join(other) if other else ''))
        bare = MINE.intersection(b.names[a])
        if bare and len(bare) >= len(facts.known.intersection(b.names[a]) - MINE):
            put(a, 'owned', 'type-name' if bare & set(spec.ROOTS) else 'type-name-held', 'passes the type name ' + ' '.join(sorted(bare)))
    for a, o in owners.items():
        if o == 'l1-shared' and a not in out:
            put(a, 'owned', 'owner-on-main', 'registered under l1-shared; no rule finds it. Earlier packets: %s. Reached from %s' % (
                packets.get(a, 'nothing'), hexes(facts.up(a)) or 'no direct reference'))
    # Reached only from the functions found so far
    counted = {a for a, v in out.items() if v[1] == 'yes'}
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
            put(a, 'undecided', 'reached-only', text + '; no window and no owner of its own')
        else:
            put(a, 'library' if '/' in o else 'foreign:' + o, 'reached-only', text + '; keeps the owner it has')
    for a, o in owners.items():
        if o.startswith('l1-shared') and a not in out:
            put(a, 'library', 'tagged-on-main', 'dependency row of l1-shared; names no l1-shared type or file')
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
    path.write_text(json.dumps(small))
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    full, empty = byte_progress.load_registry, {'schema_version': 1, 'windows': [], 'data_windows': [], 'evidence_sha256': {}, 'targets': {}}
    byte_progress.load_registry = lambda root, p='': full(root, p) if 'data-windows' not in str(p) else empty
    try:
        rows = byte_progress.load_coverage(ROOT, str(path.relative_to(ROOT)), components)['windows']
    finally:
        byte_progress.load_registry = full
        path.unlink()
    return {r['start']: 'raw' if r['raw_equal'] else 'relocations' if r['relocation_qualified'] else 'differs' for r in rows}


def data_windows():
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    out = collections.defaultdict(list)
    for path in [None] + index['shards']:
        d = index if path is None else json.loads((ROOT / path).read_text())
        for w in d.get('data_windows') or d.get('windows') or []:
            if w.get('target') == 'node115':
                out[w['section']].append((w['address'], w['address'] + w['size'], w['id']))
    return {k: sorted(v) for k, v in out.items()}


def covered(windows, at, size):
    """Id of the window (or 'several') that covers [at, at + size), else ''. Windows of one section do not overlap."""
    i, end, ids = bisect.bisect_right(windows, (at, float('inf'), '')) - 1, at + size, []
    while i >= 0 and at < end and i < len(windows) and windows[i][0] <= at < windows[i][1]:
        ids.append(windows[i][2])
        at = windows[i][1]
        i += 1
    return '' if at < end else ids[0] if len(ids) == 1 else 'several'


# ---- unwind records -------------------------------------------------------------------------------------------------------------------------

def uleb(data, at):
    v = s = 0
    while True:
        c = data[at]
        v |= (c & 127) << s
        at, s = at + 1, s + 7
        if c < 128:
            return v, at


def frames(im):
    """start -> (record address, record size, LSDA address or 0), read from .eh_frame here and not by tools/fde_extents.py."""
    base, _, size, _ = im.sections['.eh_frame']
    data, out, augment, at = im.read('.eh_frame', base, size), {}, {}, 0
    while at + 4 <= size:
        length, = struct.unpack_from('<I', data, at)
        if not length:
            break
        cie, = struct.unpack_from('<I', data, at + 4)
        if not cie:
            end = data.index(0, at + 9)
            augment[at] = b'L' in data[at + 9:end]
        else:
            place = base + at + 8
            start, extent = struct.unpack_from('<iI', data, at + 8)
            n, p = uleb(data, at + 16)
            lsda = 0
            if augment[at + 4 - cie] and n >= 4:
                d, = struct.unpack_from('<i', data, p)
                lsda = base + p + d if d else 0
            out[place + start] = (base + at, length + 4, lsda, extent)
        at += length + 4
    return out


def lsda_size(im, va):
    """Header, call sites and action table up to the end of the type table (or of the action records that the call sites reach)."""
    base, _, size, _ = im.sections['.gcc_except_table']
    data, at = im.read('.gcc_except_table', va, min(65536, base + size - va)), 0
    if data[0] != 0xFF:
        raise ValueError('landing pad base')
    at, tt = 2, None
    if data[1] != 0xFF:
        n, at = uleb(data, at)
        tt = at + n
    n, at = uleb(data, at + 1)
    if tt is not None:
        return tt
    end, last = at + n, 0
    while at < end:
        for _ in range(4):
            v, at = uleb(data, at)
        last = max(last, v)
    if last:
        p = end + last - 1
        for _ in range(2):
            _, p = uleb(data, p)
        return p
    return end


def verdicts():
    """start -> {verdict: packet} from the committed unwind comparisons that list one verdict per function."""
    out = collections.defaultdict(dict)
    known = {'equal': 'equal', 'padding': 'padding', 'call-site-ranges': 'different'}
    for folder in sorted(p.parent for p in W.glob('*/results.tsv') if 'unwind' in p.parent.name or p.parent.name in UNWIND):
        rows = table(folder / 'results.tsv')
        if rows and 'start' in rows[0] and 'result' in rows[0]:
            for r in rows:
                if r['result'] in known:
                    out[int(r['start'], 16)].setdefault(known[r['result']], folder.name)
    for name in ('RE-001-i3914-l1-shared-unwind-objects', 'RE-001-i3914-l1-shared-unwind-rebuilt'):
        for r in json.loads((W / name / 'records.json').read_text())['records']:
            out[int(r['start'], 16)].setdefault('equal' if all(r['equal'].values()) else 'different', name)
    for r in table(W / 'RE-008-node115-consensus-unwind-join/supplement.tsv'):
        if r['unwind'] in known:
            out[int(r['start'], 16)].setdefault(known[r['unwind']], 'RE-008-node115-consensus-unwind-join')
    return out


# ---- the measurement of the owned functions ----------------------------------------------------------------------------------------------------

def edges(b, a):
    """(function starts reached, imports and other pointers without a function) by call, jump, GOT call and address in code."""
    lost = 0
    for _, kind, to in b.row[a].calls:
        if kind.startswith('got') and b.image.relative.get(to) is None:
            lost += 1
    return (b.callees[a] | b.takes[a]) - {a}, lost


def objects(b, a):
    """{(section, address)}: every .rodata and .data.rel.ro address the function refers to."""
    return {(s, to) for _, _, to, _ in b.row[a].refs for s in ('.rodata', '.data.rel.ro') if b.image.inside(s, to)}


def measure(b, out, owners):
    data, seen = data_windows(), verdicts()
    fde = frames(b.image)
    named = {int(r['start_va'], 16): r for r in owner_table()}
    rows, objs, targets, imports = [], collections.defaultdict(set), collections.defaultdict(set), 0
    for a in sorted(a for a, v in out.items() if v[1] == 'yes'):
        at, size, lsda, _ = fde[a]
        fde_ok = covered(data['.eh_frame'], at, size)
        lsda_ok = covered(data['.gcc_except_table'], lsda, lsda_size(b.image, lsda)) if lsda else 'none'
        v = seen.get(a, {})
        if 'equal' in v:
            state, source = 'equal', v['equal']
        elif fde_ok and lsda_ok:
            state, source = 'equal', 'data windows ' + fde_ok
        else:
            state = next((k for k in ('padding', 'different') if k in v), 'no-verdict')
            source = v.get(state, '')
        o, (t, lost) = objects(b, a), edges(b, a)
        imports += lost
        for x in o:
            objs[x].add(a)
        for x in t:
            targets[x].add(a)
        rows.append(dict(start='%#x' % a, bytes=b.size[a], fde='yes' if fde_ok else 'no', lsda={'': 'no', 'none': 'none'}.get(lsda_ok, 'yes'),
                         unwind=state, unwind_source=source, o=o, t=t, indirect=b.row[a].indirect))
    olist = [dict(section=s, address='%#x' % x, users=len(u), user=hexes(u, 3), window=covered(data[s], x, 1)) for (s, x), u in sorted(objs.items())]
    closed = {(r['section'], int(r['address'], 16)) for r in olist if r['window']}
    tlist = []
    for x, u in sorted(targets.items()):
        n = named.get(x)
        if x in owners:
            state, who = 'registered', owners[x]
        elif x in out and out[x][1] == 'yes':
            state, who = 'owned-no-window', 'l1-shared'
        elif n and n['class'] != 'unknown' and n['owner']:
            state, who = 'named-no-window', '%s (%s, %s)' % (n['owner'], n['class'], n['rule'])
        else:
            state, who = 'open', ''
        tlist.append(dict(target='%#x' % x, bytes=b.size[x], users=len(u), user=hexes(u, 3), state=state, owner=who))
    ok = {int(r['target'], 16) for r in tlist if r['state'] == 'registered'}
    for r in rows:
        o, t = r.pop('o'), r.pop('t')
        for s, k in (('.rodata', 'rodata'), ('.data.rel.ro', 'relro')):
            r[k] = sum(x[0] == s for x in o)
            r[k + '_open'] = sum(x[0] == s and x not in closed for x in o)
        r['targets'], r['targets_open'] = len(t), len(t - ok)
    return rows, olist, tlist, imports


def owner_table():
    """owners.tsv.gz with the rows of owners-patch.tsv in place of the old ones, as its README says."""
    lines = gzip.decompress((OWNER_TABLES / 'owners.tsv.gz').read_bytes()).decode().splitlines()
    rows = {r['start_va']: r for r in csv.DictReader(lines, delimiter='\t', quoting=csv.QUOTE_NONE)}
    return [*{**rows, **{r['start_va']: r for r in table(OWNER_TABLES / 'owners-patch.tsv')}}.values()]


def tally(rows, key):
    out = {}
    for r in rows:
        x = out.setdefault(r[key], {'functions': 0, 'bytes': 0})
        x['functions'] += 1
        x['bytes'] += int(r['bytes'])
    return dict(sorted(out.items()))


def count(rows, m, objs, targets):
    """Everything summary.json states about the tables."""
    mine = [r for r in rows if r['counted'] == 'yes']
    size = lambda s: {'functions': len(s), 'bytes': sum(int(r['bytes']) for r in s)}  # noqa: E731
    here = lambda r: r['registry_owner'].split('/')[0] == 'l1-shared'  # noqa: E731
    out = {'owned': size(mine), 'owned_by_rule': tally(mine, 'rule'), 'owned_by_compare': tally([dict(r, compare=r['compare'] or 'no window') for r in mine], 'compare'),
           'owned_held_types_only': size([r for r in mine if r['rule'].endswith('-held')]),
           'owned_registered_l1_shared': size([r for r in mine if r['registry_owner'] == 'l1-shared']),
           'owned_registered_elsewhere': size([r for r in mine if r['registry_owner'] not in ('', 'l1-shared')]),
           'owned_registered_elsewhere_by_owner': tally([r for r in mine if r['registry_owner'] not in ('', 'l1-shared')], 'registry_owner'),
           'owned_without_window': size([r for r in mine if not r['registry_owner']]),
           'not_owned': {k: size([r for r in rows if r['counted'] == 'no' and r['decision'].split(':')[0] == k]) for k in ('foreign', 'library', 'undecided')},
           'registered_l1_shared_but_foreign': size([r for r in rows if here(r) and r['decision'].startswith('foreign')]),
           'registered_l1_shared_but_undecided': size([r for r in rows if r['registry_owner'] == 'l1-shared' and r['decision'] == 'undecided']),
           'undecided_by_registration': {'registered': size([r for r in rows if r['decision'] == 'undecided' and r['registry_owner']]),
                                         'no window': size([r for r in rows if r['decision'] == 'undecided' and not r['registry_owner']])},
           'unwind': tally(m, 'unwind'), 'unwind_records_in_data_windows': {'fde': tally(m, 'fde'), 'lsda': tally(m, 'lsda')},
           'targets': tally(targets, 'state'), 'functions_with_every_target_registered': sum(int(r['targets_open']) == 0 for r in m),
           'indirect_calls': {'functions': sum(int(r['indirect']) > 0 for r in m), 'sites': sum(int(r['indirect']) for r in m)}, 'objects': {}}
    for s in ('.rodata', '.data.rel.ro'):
        o = [r for r in objs if r['section'] == s]
        k = {'.rodata': 'rodata_open', '.data.rel.ro': 'relro_open'}[s]
        out['objects'][s] = {'addresses': len(o), 'in_a_data_window': sum(bool(r['window']) for r in o), 'open': sum(not r['window'] for r in o),
                             'functions_with_an_open_address': sum(int(r[k]) > 0 for r in m)}
    return out


def moves(rows):
    for r in rows:
        o = r['registry_owner']
        if r['counted'] == 'yes' and o not in ('', 'l1-shared'):
            yield dict(start=r['start'], bytes=r['bytes'], **{'from': o}, to='l1-shared', rule=r['rule'], evidence=r['evidence'])
        elif o == 'l1-shared' and r['decision'].startswith('foreign:'):
            yield dict(start=r['start'], bytes=r['bytes'], **{'from': o}, to=r['decision'].split(':')[1], rule=r['rule'], evidence=r['evidence'])


FILES = {'inventory.tsv': COLUMNS, 'owned.tsv': MEASURE, 'data-objects.tsv': 'section address users user window'.split(),
         'call-targets.tsv': 'target bytes users user state owner'.split(), 'proposed-moves.tsv': 'start bytes from to rule evidence'.split()}


def write():
    b = features.Binary()
    facts = Facts(b)
    windows, index = registry()
    owners = {a: owner_of(w) for a, w in windows.items()}
    out, bad = decide(b, facts, owners, hand(), packet_evidence())
    if bad:
        raise SystemExit('\n'.join(bad))
    mine = [windows[a] for a, v in out.items() if a in windows and (v[1] == 'yes' or owners[a].startswith('l1-shared'))]
    if any(w['end'] != b.end[w['start']] for w in mine):
        raise SystemExit('a window is not one whole function')
    state = states(mine, index)
    rows = [dict(zip(COLUMNS, ('%#x' % a, b.size[a], *out[a], owners.get(a, ''), state.get(a, '')))) for a in sorted(out)]
    m, objs, targets, imports = measure(b, out, owners)
    for name, r in (('inventory.tsv', rows), ('owned.tsv', m), ('data-objects.tsv', objs), ('call-targets.tsv', targets), ('proposed-moves.tsv', moves(rows))):
        dump(name, r, FILES[name])
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    s = {'target_sha256': features.scan.SHA, 'issue': 3914, 'component': 'l1-shared', 'registry_commit': head, 'functions_in_text': len(b.starts), 'candidates': len(rows),
         'import_calls': imports, **count(*(table(HERE / n) for n in ('inventory.tsv', 'owned.tsv', 'data-objects.tsv', 'call-targets.tsv')))}
    (HERE / 'summary.json').write_text(json.dumps(s, indent=1) + '\n')
    print(json.dumps(s, indent=1))


def need(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what)
    if not ok:
        raise SystemExit(1)


def check():
    b = features.Binary()
    facts = Facts(b)
    rows, m, objs, targets, prop = (table(HERE / n) for n in FILES)
    old = {int(r['start'], 16): r for r in rows}
    owners = {a: r['registry_owner'] for a, r in old.items() if r['registry_owner']}
    want = {a: tuple(r[c] for c in COLUMNS[2:6]) for a, r in old.items()}
    packets, hands = packet_evidence(), hand()
    out, bad = decide(b, facts, owners, hands, packets)
    need(not bad, 'every condition of decisions.tsv holds in #115: %d functions, %d conditions' % (len(hands), sum(len(r['checks'].split()) for r in hands.values())))
    # A registered owner decides nothing for a function that is not in the table, so the two sets can be compared directly.
    need(out == want, 'inventory.tsv is reproduced: %d candidates' % len(want))
    fde = frames(b.image)
    need({a: v[3] for a, v in fde.items() if a in b.size} == b.size, 'a second reader of .eh_frame gives the same %d extents' % len(b.size))
    need(all(b.size[a] == int(r['bytes']) for a, r in old.items()), 'every candidate is one whole .eh_frame function')
    mine = {a for a, v in out.items() if v[1] == 'yes'}
    need({int(r['start'], 16) for r in m} == mine, 'owned.tsv has one row per owned function: %d' % len(mine))
    seen = collections.defaultdict(set), collections.defaultdict(set)
    for a in mine:
        for x in objects(b, a):
            seen[0][x].add(a)
        for x in edges(b, a)[0]:
            seen[1][x].add(a)
    need({(r['section'], int(r['address'], 16)): int(r['users']) for r in objs} == {k: len(v) for k, v in seen[0].items()}, 'data-objects.tsv holds every referenced address: %d' % len(objs))
    need({int(r['target'], 16): int(r['users']) for r in targets} == {k: len(v) for k, v in seen[1].items()}, 'call-targets.tsv holds every reached function: %d' % len(targets))
    need([{k: str(v) for k, v in r.items()} for r in moves(rows)] == prop, 'proposed-moves.tsv follows from inventory.tsv: %d rows' % len(prop))
    s = json.loads((HERE / 'summary.json').read_text())
    now = count(rows, m, objs, targets)
    need({k: s[k] for k in now} == now, 'summary.json counts the tables: %(functions)d functions, %(bytes)d bytes' % s['owned'])
    components = json.loads((ROOT / 'research/components.json').read_text())
    components = components if isinstance(components, list) else components['components']
    pattern = [(p, c['id']) for c in components for p in c['patterns']]
    files = {x[0] for a in b.starts for x in b.first_party(a) if x[0].startswith('l1/src/')}
    best = {f: max(((len(p), c) for p, c in pattern if fnmatch.fnmatch(f.replace('/src/', '/', 1), p)), default=(0, ''))[1] for f in files}
    need({f for f, c in best.items() if c == 'l1-shared'} == set(spec.FILES), 'the eight files are the l1-shared files among the %d l1/src files in Locations' % len(files))
    # Corruption controls: each changes one input and must change the answer
    types = {a: () if a == 0x1EEB790 else t for a, t in b.types.items()}
    broken = copy.copy(b)
    broken.types = types
    g = copy.copy(facts)
    g.b, g.derive = broken, {a: {t.split('::')[0] for t in v} for a, v in types.items()}
    need(decide(broken, g, owners, hands, packets)[0].get(0x1EEB790) != want[0x1EEB790], 'control: without its derive text the decision on 0x1eeb790 changes')
    g = copy.copy(facts)
    g.keys = {**facts.keys, 'UniqueKeyState': facts.keys['UniqueKeyState'] - {0x28A05E0}}
    need(decide(b, g, owners, hands, packets)[0].get(0x28A05E0) != want[0x28A05E0], 'control: without the keys qst and vts the decision on 0x28a05e0 changes')
    broken = copy.copy(b)
    broken.locations = {a: () if a == 0x2BB7270 else v for a, v in b.locations.items()}
    g = copy.copy(facts)
    g.b = broken
    need(decide(broken, g, owners, hands, packets)[0].get(0x2BB7270) != want[0x2BB7270], 'control: without its Location 0x2bb7270 is not owned')
    broken = copy.copy(b)
    broken.callees = collections.defaultdict(set, {a: v - {0x2BB98A0} for a, v in b.callees.items()})
    g = copy.copy(facts)
    g.b = broken
    need(any('0x2bb68e0' in x for x in decide(broken, g, owners, hands, packets)[1]), 'control: without its call to 0x2bb98a0 the decision on 0x2bb68e0 fails')
    need(count([dict(r, counted='no') if r['start'] == '0x2bb7270' else r for r in rows], m, objs, targets) != now, 'control: leaving one owned function out changes the summary')


def live():
    windows, _ = registry()
    now = {'%#x' % a: owner_of(w) for a, w in windows.items()}
    rows = table(HERE / 'inventory.tsv')
    print('owner changed:', *('%s %s -> %s;' % (r['start'], r['registry_owner'] or 'none', now.get(r['start'], 'none')) for r in rows if r['registry_owner'] != now.get(r['start'], '')))
    print('registered under l1-shared, not in the table:', *(a for a, o in now.items() if o.startswith('l1-shared') and a not in {r['start'] for r in rows}))
    print('owned, still without a window:', *(r['start'] for r in rows if r['counted'] == 'yes' and r['start'] not in now))


if __name__ == '__main__':
    mode = {'--write': write, '--check': check, '--live': live}.get(sys.argv[1] if len(sys.argv) == 2 else '')
    if not mode:
        raise SystemExit(__doc__)
    mode()
