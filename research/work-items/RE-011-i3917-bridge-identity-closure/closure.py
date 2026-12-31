#!/usr/bin/env python3
"""Measure the seven points of the identity bar for the counted bridge functions of node #115. See README.md.

  closure.py --write      functions.tsv, destinations.tsv and measure.json from #115, the registry and the ledgers of this checkout
  closure.py --check      the same measurement again; fails if a point got worse than the committed files say
  closure.py --self-test  corruption controls: one defect per point, each must be reported

The target is parsed as data and never run. About 0.7 GB of memory and half a minute.
"""
import bisect
import collections
import csv
import hashlib
import io
import json
import lzma
import re
import struct
import sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
sys.path[:0] = [str(ITEMS / 'RE-001-node115-relocation-engine'), str(ROOT / 'tools')]
import engine  # noqa: E402

LIST = ITEMS / 'RE-011-i3917-bridge-binary-inventory/inventory.tsv'
FILLED = ('RE-011-i3917-bridge-relocations-final', 'RE-011-i3917-bridge-plain-writers-relocations-final',
          'RE-011-i3917-bridge-settle-expired-relocations-final', 'RE-011-i3917-bridge-shared-rows-relocations-final',
          *('RE-010-i3912-action-wire-%s-relocations-final' % x for x in ('b', 'c', 'd', 'e', 'f', 'h', 'named-copies')))
OBJECTS = ITEMS / 'RE-011-i3917-bridge-relocation-destinations/destinations.tsv'
CONTENT = ITEMS / 'RE-001-node115-operand-content-audit/findings.tsv.xz'
REUSED = ITEMS / 'RE-001-node115-operand-content-audit/reuse.tsv'
UNWIND = ('RE-011-i3917-bridge-unwind-rest',)
# These packets compared the CIE, the call frame program, the encoding, the call sites and the action bytes, but not which personality routine and types.
PARTLY = ('RE-011-i3917-bridge-unwind-rest', 'RE-011-i3917-bridge-unwind-objects')
JSON = 'RE-011-i3917-bridge-json-release'  # bodies compiled with serde_json 1.0.152, and unwind records compared in every part
# Data that cannot have a data window, with the packet that compares it with a compiled object.
POINTER_ONLY = {}
# Compiled names that stand for several functions, with what the name leaves out.
TREE, DEQUE = '_ZN5alloc11collections5btree', '_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$'
NAMES_OF_SEVERAL = {
    '_ZN108_$LT$alloc..collections..btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next': 'key and value',
    '_ZN120_$LT$alloc..collections..btree..set..BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$T$GT$$GT$9from_iter': 'iterator',
    TREE + '3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next': 'key and value',
    TREE + '6search142_$LT$impl$u20$alloc..collections..btree..node..NodeRef$LT$BorrowType$C$K$C$V$C$alloc..collections..btree..node..marker'
    '..LeafOrInternal$GT$$GT$11search_tree': 'key and value',
    DEQUE + '16binary_search_by': 'item and comparison',
    '_ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop': 'item',
    '_ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one': 'item',
    '_ZN91_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone': 'item',
    '_ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone13clone_subtree': 'key and value',
    '_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop': 'key and value',
    '_ZN3rmp6encode4uint10write_uint': 'writer', '_ZN4base9tree_next': 'key and value (a stand-in of the harness)',
    '_ZN89_$LT$vote_map..IterMut$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next': 'key and value (a stand-in of the harness)',
    '_ZN99_$LT$alloc..collections..btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop': 'key and value',
    '_ZN8vote_map7release': 'key and value (a stand-in of the harness)',
    'write_array_len': 'writer', 'write_map_len': 'writer', 'write_str': 'writer', 'write_uint': 'writer'}
BUILDS = Path(__file__).resolve().parent / 'builds.tsv'  # packets whose build needs more than release with overflow checks and unedited libraries
EDITED = 'an edited library source'
OWN_LOCATIONS = ITEMS / 'RE-011-i3917-bridge-own-locations/locations.json'  # Locations that the compiled bridge functions themselves emit
RELEASES = Path(__file__).resolve().parent / 'releases.tsv'  # the serde_json release behind every counted function with a Location in serde_json
CONTRADICTED = 'equal bytes, but built with a serde_json release that #115 contradicts'
SERDE = '/z_vendor/serde_json/src/'
FILLING = re.compile('relocations-(final|wave1)$|relocations-raw-equal$|exact-copy-registration$|operand-content-audit$|rodata-got-placements$')
# Operands that no filling packet classifies: older packets placed them, many with the destination they saw in #115.
EARLIER = 'placed by an older packet, not classified'
ROW = 'id component dependency target start end source evidence target_body_sha256 comparison_mode'.split()
DATA = ('.rodata', '.data.rel.ro', '.data')
FUNCTIONS = 'start bytes basis code window owner tag fields recorded compiled_fields unwind record origin setting release'.split()
DESTINATIONS = 'address kind users first_user fields window bytes owner tag compare'.split()
POINTS = {1: 'extents', 2: 'raw-equal', 3: 'relocation operands', 4: 'code destinations', 5: 'data destinations', 6: 'unwind records'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def text(columns, rows):
    out = io.StringIO()
    for r in [columns, *rows]:
        out.write('\t'.join(map(str, r)) + '\n')
    return out.getvalue()


class World:
    """Everything the measurement reads. The controls change one attribute of it."""

    def __init__(self):
        import byte_progress
        import unwind_compare_115 as uc
        import unwind_registry
        self.uc, self.registry = uc, unwind_registry
        self.image, self.files = engine.Image(), engine.Files()
        self.counted = [(int(r['start'], 16), int(r['end'], 16), r['found_by']) for r in table(LIST)
                        if r['decision'] == 'bridge' or r['decision'] == 'undecided' and r['owner_on_main'] == 'bridge']
        self.code, wanted = collections.defaultdict(list), {a for a, *_ in self.counted}
        for shard, doc in engine.shards():
            for w in doc.get('windows', ()):
                if w['target'] == 'node115':  # the evidence chain is needed for the counted functions only
                    self.code[w['start']].append(w if w['start'] in wanted else {k: w[k] for k in ROW if k in w})
        self.spans = sorted((w['start'], w['end']) for ws in self.code.values() for w in ws)
        self.builds = collections.defaultdict(list)
        for b in table(BUILDS):
            self.builds[b['packet']].append(b)
        self.releases = {int(r['start'], 16): r for r in table(RELEASES)}
        for r in self.releases.values():  # the release is read from the lock file of the packet again
            lock = (ITEMS / r['packet'] / r['lock file']).read_text()
            if 'name = "serde_json"\nversion = "%s"' % r['release'] not in lock:
                raise ValueError(r['start'] + ': another release in the lock file')
        rows = byte_progress.load_registry(ROOT, 'research/data-windows.json')['data_windows']
        self.data = sorted((w for w in rows if w['target'] == 'node115'), key=lambda w: (w['address'], w['size']))
        self.data_at = [w['address'] for w in self.data]
        self.frames = uc.Image(self.image.data, uc.TARGET_NAMES)
        # tools/unwind_registry.py computes the digest of every record it calls equal again from #115.
        ledgers = unwind_registry.import_ledgers(self.frames)
        self.equal = {a: r for a, r in ledgers.items() if r['result'] == 'equal'}
        self.padded = {a for a, r in ledgers.items() if r['result'] == 'padding'}  # every part equal but the DW_CFA_nop bytes after the program
        # The records of this packet hold the #115 side in full; rest.py checks them against the node. The registry tool does not import them.
        for name in UNWIND:
            for r in json.loads((ITEMS / name / 'records.json').read_text())['records']:
                start = int(r['start'], 16)
                if len(r['equal']) == 3 and all(v is True for v in r['equal'].values()):
                    self.equal.setdefault(start, {'record': unwind_registry.frame_digest(self.frames.frame(start)),
                                                  'evidence': 'research/work-items/%s/records.json' % name})
        if (ITEMS / JSON / 'unwind.tsv').exists():
            for r in table(ITEMS / JSON / 'unwind.tsv'):
                start = int(r['start'], 16)
                if r['result'] == 'equal' and (start not in self.equal or self.equal[start]['evidence'].split('/')[2] in PARTLY):
                    self.equal[start] = {'record': r['record'], 'evidence': 'research/work-items/%s/unwind.tsv' % JSON}

    def cover(self, va):
        """The smallest registered data window around an address."""
        i, best = bisect.bisect_right(self.data_at, va) - 1, None
        for w in self.data[max(i - 40, 0):i + 1]:
            if w['address'] <= va < w['address'] + w['size'] and (best is None or w['size'] < best['size']):
                best = w
        return best

    def body(self, w):
        return self.files.body(w['source'], w['source'].get('length', w['end'] - w['start']))

    def state(self, w):
        if w.get('comparison_mode') == 'extent-mismatch' or self.image.starts.get(w['start']) != w['end'] - w['start']:
            return 'extent mismatch'
        size = w['end'] - w['start']
        return 'raw-equal' if self.body(w) == self.image.read(w['start'], size) else 'equal outside fields'

    def origin(self, w):
        """The oldest work item in the row's chain that does more than fill or copy."""
        found = [part.split('/')[2] for row in self.files.chain(w) for part in (str((row.get('source') or {}).get('path')), str(row.get('evidence')))
                 if part.startswith('research/work-items/')]
        return next((name for name in reversed(found) if not FILLING.search(name)), found[-1] if found else '')

    def setting(self, w, source):
        """What the newest build listed in builds.tsv needs for this row; None if none is listed. source: the function whose body the row reuses."""
        for row in self.files.chain(w):
            for part in (str((row.get('source') or {}).get('path')), str(row.get('evidence'))):
                for b in self.builds.get(part.split('/')[2] if part.startswith('research/work-items/') else '', ()):
                    if b['windows'] == 'all' or {'%#x' % w['start'], source} & set(b['windows'].split()):
                        return ': '.join(filter(None, (b['kind'], b['flags'] or b['what']))) if b['kind'] != 'none' else ''
        return None

    def release(self, w):
        """The row of releases.tsv for a function whose newest compiled body comes from that build; None if another build replaced it."""
        names = [str((row.get('source') or {}).get('path')) for row in self.files.chain(w)]
        return None if any(n.startswith('research/work-items/%s/' % JSON) for n in names) else self.releases.get(w['start'])

    def older(self, w):
        """The newest work item in the row's chain that is not one of the filling packets."""
        names = [str(row.get('evidence')).split('/')[2] for row in self.files.chain(w) if str(row.get('evidence')).startswith('research/work-items/')]
        return next((name for name in names if name not in FILLED), 'unknown')

    def compiled_fields(self, w, operands):
        """offset -> relocation record of the compiled object: from the row, its earlier candidates and the evidence files of both."""
        size, out = w['end'] - w['start'], {}
        for row in self.files.chain(w):
            if row.get('end', w['end']) - row.get('start', w['start']) != size:
                continue
            if row.get('relocations'):
                for x in self.files.fields(row['relocations'])[0]:
                    if 'offset' in x and engine.kind_of(x) is not None:
                        out[x['offset']] = x
            if str(row.get('evidence')).endswith('.json'):
                for off, x in harvest(self.files.json(row['evidence']), w['start'], operands).items():
                    out.setdefault(off, x)
        return out


def harvest(doc, start, operands):
    """Relocation records of the object that an evidence file names for this window. A list with an offset that is no operand is not its."""
    names = {v.lower(): k for k, v in engine.KIND_NAMES.items()}

    def record(x):
        if isinstance(x, list) and len(x) >= 4 and all(type(v) is int for v in x[:3]) and isinstance(x[3], str) and x[1] in engine.KIND_NAMES:
            return {'offset': x[0], 'kind': x[1], 'addend': x[2], 'symbol': x[3]}
        if not isinstance(x, dict):
            return None
        kind = names.get(str(x.get('kind')).lower().removeprefix('r_x86_64_'), x.get('kind'))
        if type(x.get('field')) is int and 'rebuilt' in x:  # a packet that kept the symbol but not the type
            return {'offset': x['field'], 'kind': None, 'symbol': x['rebuilt']}
        return {**x, 'kind': kind} if type(x.get('offset')) is int and kind in engine.KIND_NAMES else None

    def lists(o):
        for v in o.values() if isinstance(o, dict) else o if isinstance(o, list) else ():
            yield from lists(v)
        if isinstance(o, list) and o and all(record(x) for x in o):
            yield [record(x) for x in o]

    def homes(o):
        if isinstance(o, dict) and o.get('start') in (start, hex(start)):
            yield o
        for v in o.values() if isinstance(o, dict) else o if isinstance(o, list) else ():
            yield from homes(v)
    out = {}
    for home in homes(doc):
        for off in home.get('memcmp_fields', ()):  # RE-011-node115-bridge-identity-batch-16 keeps the resolved import calls apart
            out[off] = {'offset': off, 'kind': None, 'symbol': 'memcmp'}
        for found in lists(home):
            if {x['offset'] for x in found} <= operands.keys():
                for x in found:
                    out.setdefault(x['offset'], x)
    return out


def supports():
    """(window, field) -> how the destination of a filled field was obtained; {} where no packet says."""
    out = {}
    for name in FILLED:
        for r in json.loads((ITEMS / name / 'comparison.json').read_text())['records']:
            for off, kind, addend, va, final, cls, basis, note in r['fields']:
                out[r['start'], off] = 'predicted' if basis != 'read' else {'nothing else': 'read', None: 'read'}.get(note, 'read, ' + str(note))
    for r in table(OBJECTS):  # what the compiled object refers to, compared with the destination in #115
        key = int(r['function'], 16), int(r['offset'])
        if r['result'] == 'equal' and out.get(key, 'read') == 'read':
            out[key] = 'read, compiled object equal'
    for r in csv.DictReader(io.StringIO(lzma.decompress(CONTENT.read_bytes()).decode()), delimiter='\t', quoting=csv.QUOTE_NONE):
        key = int(r['window'], 16), int(r['field'])  # what the compiled operand points to, as the content audit found it
        if r['class'] == 'equal' and out.get(key, 'read') == 'read':
            out[key] = 'read, compiled content equal'
    return out


def reused(functions):
    """verdict of the content audit -> the counted functions whose row used the body compiled for another function, when that audit was made."""
    mine, out = {f[0] for f in functions}, collections.defaultdict(list)
    for r in table(REUSED):
        if r['window'] in mine:
            out[r['verdict']].append(r['window'])
    return {verdict: sorted(out[verdict]) for verdict in sorted(out)}


def audited(functions):
    """class of the content audit -> data operands of the counted functions."""
    mine = {f[0] for f in functions}
    rows = csv.DictReader(io.StringIO(lzma.decompress(CONTENT.read_bytes()).decode()), delimiter='\t', quoting=csv.QUOTE_NONE)
    return dict(sorted(collections.Counter(r['class'] for r in rows if r['window'] in mine).items()))


def plain(symbol):
    """A compiled symbol without crate hashes and unit suffixes, or None for a name that says nothing."""
    s = re.sub(r'^\.text\.(unlikely\.)?', '', symbol)
    s = re.sub(r'\.llvm\.(\d+|<path-hash>)$', '', s)
    s = re.sub(r'17h([0-9a-f]{16}|<hash>|<path-hash>)?E?$', '', s)
    s = re.sub(r'Cs[0-9a-zA-Z]{1,14}_', 'Cs_', s)
    return s if s and not s.startswith(('anon', '.', 'fn', 'GOT anon')) else None


def location(world, va):
    """path:line:column of the core::panic::Location at va, or None."""
    text, image = world.image.relative(va), world.image
    if text is None or world.image.section(va) != world.image.section(va + 23):
        return None
    size, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    if not 3 < size < 400 or not line or not column:
        return None
    path = image.read(text, size)
    return '%s:%d:%d' % (path.decode(), line, column) if path.endswith(b'.rs') else None


def destination(world, va):
    """(final address or import name, kind) of an operand's address."""
    image, section = world.image, world.image.section(va)
    if section == '.got':
        final = image.got.get(va)
        if isinstance(final, str):
            return (final[7:], 'import') if final.startswith('import:') else (va, 'GOT slot with ' + final)
        if final in image.starts:
            return final, 'function'
        inside = image.section(final) if final is not None else None
        return (final, inside) if inside in DATA or inside == '.bss' else (va, 'GOT slot to no function')
    if section == '.plt':
        return (image.plt[va][7:], 'import') if va in image.plt else (va, 'inside a .plt entry')
    if section == '.text':
        return (va, 'function') if va in image.starts else (va, 'inside a function')
    return va, section or 'no section'


def table_problems(world, start, blocks, tables):
    """[(operand, what is wrong)] for the jump tables of one function; tables: {.rodata operand: (address, whether the code uses it as a table,
    length from the bounds check or None)}. The code pattern misses a few, so an operand into a window of tables counts too if its word fits.

    A compiled function puts its tables one after the other into one section, which is one data window. So they must fill that window from
    its start without a gap, be as long as the bounds checks say, and hold only addresses of instructions. A table that is moved breaks that."""
    out, loose, windows = [], 0, collections.defaultdict(lambda: collections.defaultdict(list))
    held = {off: world.cover(va) for off, (va, *_) in tables.items()}
    ranges = {off: (w['address'], w['address'] + w['size']) for off, w in held.items() if w is not None}
    sure = {ranges[off] for off, (_, table, _) in tables.items() if table and off in ranges}
    for off, (va, table, length) in tables.items():
        if off not in ranges:
            out += [(off, 'no data window')] if table else []
        elif table or ranges[off] in sure and va + struct.unpack('<i', world.image.read(va, 4))[0] - start in blocks:
            windows[ranges[off]][va].append((off, length))
    for (low, high), found in windows.items():
        places, before = sorted(found), 0
        for va, end in zip(places, places[1:] + [high]):
            words = struct.unpack('<%di' % ((end - va) // 4), world.image.read(va, (end - va) // 4 * 4))
            good = next((i for i, x in enumerate(words) if va + x - start not in blocks), len(words))
            known = next((n for _, n in found[va] if n), None)
            loose += before is None and known is None  # neither this table nor the one before it has a length: a shift of the border is not seen
            before = known
            for off, length in found[va]:
                if va == places[0] and va != low:
                    out.append((off, 'does not start its data window'))
                elif length and length > good or not good:
                    out.append((off, 'an entry reaches no instruction of the function'))
                elif length and length != len(words) or good != len(words):
                    out.append((off, 'does not fill its data window'))
    return out, sum(map(len, windows.values())), loose


def measure(world, support):
    image, bad = world.image, {p: collections.defaultdict(list) for p in POINTS}
    functions, count, basis, own = [], collections.Counter(), collections.Counter(), collections.Counter()
    users, fields_to = collections.defaultdict(set), collections.Counter()
    reuse = {r['window']: r['source window'] for r in table(REUSED)}
    seen, called = set(), collections.defaultdict(lambda: collections.defaultdict(list))
    for start, end, why in world.counted:
        size, name = end - start, hex(start)
        if start in seen:
            bad[1]['counted twice'].append(name)
        seen.add(start)
        if image.starts.get(start) != size:
            bad[1]['extent is not that of its unwind entry'].append(name)
        rows = world.code.get(start, [])
        if len(rows) != 1 or rows[0]['end'] != end:
            bad[1]['no single registered window of this extent'].append(name)
            bad[2]['no window to compare'].append(name)
            functions.append([name, size, why, 'none'] + [''] * 11)
            continue
        w, = rows
        i = bisect.bisect_left(world.spans, (start, end))
        if i and world.spans[i - 1][1] > start or i + 1 < len(world.spans) and world.spans[i + 1][0] < end:
            bad[1]['overlaps another window'].append(name)
        body = image.read(start, size)
        if sha(body) != w['target_body_sha256']:
            bad[1]['target digest'].append(name)
        state = world.state(w)
        if state != 'raw-equal':
            bad[2][state].append(name)

        # Every operand that leaves the function, whether or not a relocation record lists it.
        operands, listing = engine.decode(body, start)
        blocks = {at for at, *_ in listing}
        compiled, out, recorded, tables, serde = world.compiled_fields(w, operands), 0, 0, {}, set()
        if len(compiled) < sum(form == 'branch' or form == 'rip' for form, *_ in operands.values()):
            for twin in sorted(image.copies(start) & {a for a, *_ in world.counted} - {start}):  # same code, other operands
                for off in world.compiled_fields(world.code[twin][0], operands) if len(world.code.get(twin, ())) == 1 else ():
                    if off not in compiled:
                        compiled[off] = {'offset': off, 'kind': None}
                        count['fields recorded only for another function with the same code'] += 1
        for off, (form, after, mnemonic) in sorted(operands.items()):
            x = compiled.get(off)
            if x is not None:
                count['fields with a compiled relocation record'] += 1
            if x is not None and engine.kind_of(x) is None:
                count['of these without its type'] += 1
            elif x is not None:
                if not engine.allowed(x, form, mnemonic):
                    bad[3]['operand cannot hold the recorded type'].append('%s+%d' % (name, off))
                    continue
                got = engine.judge(image, start, listing, x, form, after - off, blocks)
                if isinstance(got, str):
                    bad[3][got].append('%s+%d' % (name, off))
            if form == 'fs':
                count['thread-local operands'] += 1
                count['of these without a compiled relocation record'] += x is None
            if form not in ('rip', 'branch'):
                continue
            va = start + after + struct.unpack_from('<i', body, off)[0]
            if start <= va < end:
                continue
            out, recorded = out + 1, recorded + (x is not None)
            if image.section(va) == '.rodata':
                tables[off] = va, *engine.table_bound(listing, off)
            to, kind = destination(world, va)
            fields_to[to, kind] += 1
            users[to, kind].add(start)
            if kind == 'function' and x and x.get('symbol') and plain(x['symbol']):
                called[plain(x['symbol'])][image.starts[to], min(image.copies(to))].append('%s+%d' % (name, off))
            how = support.get((start, off), EARLIER if x is not None else 'no compiled record found')
            basis[how] += 1
            if how == EARLIER:
                own[world.older(w)] += 1
            if image.section(va) == '.data.rel.ro' and SERDE in (location(world, va) or ''):
                serde.add(location(world, va))
        problems, held, loose = table_problems(world, start, blocks, tables)
        count['jump tables'] += held
        count['jump tables whose first word no length confirms'] += loose
        for off, problem in problems:
            bad[5]['jump table: ' + problem].append('%s+%d' % (name, off))
        for off in compiled.keys() - operands.keys():
            bad[3]['recorded field is not an operand'].append('%s+%d' % (name, off))
        count['operands that leave their function'] += out
        count['of these with a compiled relocation record'] += recorded

        digest = world.registry.frame_digest(world.frames.frame(start))
        row = world.equal.get(start)
        packet = row['evidence'].split('/')[2] if row and row['record'] == digest else None
        if start in world.padded and (packet is None or packet in PARTLY):
            bad[6]['equal but for the padding of the record'].append(name)
            packet = 'padding: ' + (packet or 'a ledger')
        elif packet is None:
            bad[6]['no equal verdict for the record of #115'].append(name)
        elif packet in PARTLY and world.frames.frame(start)['personality']:
            bad[6]['personality routine and types not compared'].append(name)
            packet = 'in part: ' + packet
        origin, setting = world.origin(w), world.setting(w, reuse.get(name))
        if setting is None and name in reuse:
            setting = world.setting(world.code[int(reuse[name], 16)][0], None) if len(world.code.get(int(reuse[name], 16), ())) == 1 else None
        if (setting or '').startswith(EDITED):
            bad[2]['equal bytes, but from an edited library source'].append(name)
        used = world.release(w)
        if serde:
            count['functions with a Location in serde_json'] += 1
            if start not in world.releases:
                bad[2]['Location in serde_json, but the release of the build is not recorded'].append(name)
        if used and used['result'] != 'fits':
            bad[2][CONTRADICTED].append(name)
        functions.append([name, size, why, state, w['id'], w['component'], w.get('dependency', ''), out, recorded, len(compiled), packet or 'open', digest, origin, setting or '',
                          'serde_json ' + used['release'] if used else ''])

    rows = []
    for (to, kind), who in sorted(users.items(), key=lambda x: (isinstance(x[0][0], str), str(x[0][1]), x[0][0] if isinstance(x[0][0], int) else 0, str(x[0][0]))):
        line = [hex(to) if isinstance(to, int) else to, kind, len(who), hex(min(who)), fields_to[to, kind]]
        if kind == 'import' or kind == '.bss':
            rows.append(line + [''] * 5)
        elif kind == 'function':
            hit = world.code.get(to, [])
            if len(hit) != 1:
                bad[4]['function without a window'].append(hex(to))
                rows.append(line + ['none', image.starts[to], '', '', 'none'])
                continue
            state = world.state(hit[0])
            if state == 'extent mismatch':
                bad[4]['its window has another size'].append(hex(to))
            rows.append(line + [hit[0]['id'], image.starts[to], hit[0]['component'], hit[0].get('dependency', ''), state])
        elif kind in DATA:
            w = world.cover(to)
            if w is None and to in POINTER_ONLY:
                rows.append(line + [POINTER_ONLY[to], '', '', '', 'pointers only, compared there'])
                continue
            if w is None:
                bad[5]['no data window'].append(hex(to))
                rows.append(line + ['none', '', '', '', 'none'])
                continue
            source = world.files.body(w['source'], w['size'])
            same = source == image.read(w['address'], w['size'])
            if not same:
                bad[5]['data window differs'].append(hex(to))
            rows.append(line + [w['id'], w['size'], w['component'], w.get('dependency', ''), 'equal' if same else 'differs'])
        else:
            bad[4 if 'function' in kind or 'GOT' in kind or 'plt' in kind else 5][kind].append(hex(to) if isinstance(to, int) else to)
            rows.append(line + [''] * 5)
    # Data and functions that the data reaches through pointers, window by window.
    todo, known, slots = [int(r[0], 16) for r in rows if r[1] in DATA and r[9] == 'equal'], set(), 0
    direct, through = {to for to, _ in users}, collections.defaultdict(set)
    while todo:
        w = world.cover(todo.pop())
        if w is None or w['address'] in known:
            continue
        known.add(w['address'])
        for at in range((w['address'] + 7) & ~7, w['address'] + w['size'] - 7, 8):
            to = image.relative(at)
            if to is None:
                continue
            slots += 1
            if image.section(to) in DATA:
                todo.append(to)
            if to not in direct:
                through[to].add(at)
    count['pointers in the data reached'] = slots
    count['data windows reached'] = len(known)
    for to, at in sorted(through.items()):
        kind = image.section(to)
        if kind in DATA and world.cover(to) is None:
            bad[5]['reached through a pointer, no data window'].append('%#x' % to)
        elif kind == '.text' and (to not in image.starts or len(world.code.get(to, ())) != 1):
            bad[4]['reached through a pointer, no window'].append('%#x' % to)
    # A first-party panic Location counts as rebuilt only if its line and column were not read from #115. So all stay open, also those that the
    # compiled function itself emits once its statement stands at the position read there.
    locations, own_build = {}, {r['address'] for r in json.loads(OWN_LOCATIONS.read_text())['records']}
    for line in rows:
        va = int(line[0], 16) if line[1] == '.data.rel.ro' else 0
        at = location(world, va) if va else None
        if at and not at.startswith('/') and '/' in at:
            locations['%#x' % va] = '%s, %d operands, window %s' % (at, line[4], line[5])
            bad[5]['first-party panic Location ' + ('compiled in its function, but at a line and column read from #115' if '%#x' % va in own_build else 'known only from a probe')].append('%#x' % va)
    # One compiled name must not lead to functions with different code, unless the name leaves out what distinguishes them.
    split = {s: v for s, v in called.items() if len(v) > 1}
    for s in split.keys() - NAMES_OF_SEVERAL.keys():
        bad[3]['one compiled name, functions with different code'].append(s)
    kinds = collections.Counter((r[1], r[9] or 'named') for r in rows)
    result = {
        'functions': len(world.counted), 'bytes': sum(e - s for s, e, _ in world.counted),
        'raw_equal': sum(f[3] == 'raw-equal' for f in functions), 'equal_outside_fields': sum(f[3] == 'equal outside fields' for f in functions),
        'raw_equal_without_reservation': len({f[0] for f in functions if f[3] == 'raw-equal'} - {x for found in bad[2].values() for x in found}),
        **dict(sorted(count.items())),
        'compiled_names': {'code operands with one': sum(len(p) for v in called.values() for p in v.values()), 'names': len(called),
                           'names that reach one body': len(called) - len(split), 'generic names that reach several': {
                               s: ['%#x (%d B): %d from %s' % (rep, size, len(at), at[0]) for (size, rep), at in sorted(split[s].items())] for s in sorted(split)}},
        'support_of_these_operands': dict(sorted(basis.items())),
        'operands_placed_by_older_packets': dict(own.most_common()),
        'windows_that_need_a_setting': dict(collections.Counter(f[13] for f in functions if f[13]).most_common()),
        'panic_locations_first_party': locations,
        'users_of_open_destinations': {**{r[0]: ['%#x' % a for a in sorted(users[int(r[0], 16), r[1]])] for r in rows if r[9] == 'none'},
                                       **{'%#x' % to: ['pointer at %#x' % a for a in sorted(at)] for to, at in sorted(through.items()) if '%#x' % to in
                                          {x for p in (4, 5) for why, found in bad[p].items() if why.startswith('reached through') for x in found}}},
        'reused_bodies_by_verdict_of_the_content_audit': reused(functions),
        'data_operands_in_the_content_audit': audited(functions),
        'destinations': {'%s, %s' % k: n for k, n in sorted(kinds.items())},
        'points': {str(p): {'name': POINTS[p], 'passes': not bad[p], 'open': {k: sorted(v) for k, v in sorted(bad[p].items())}} for p in POINTS}}
    return functions, rows, result


def report(result):
    print('%(functions)d functions, %(bytes)d bytes; %(raw_equal)d raw-equal, %(equal_outside_fields)d equal outside fields' % result)
    for p, r in result['points'].items():
        print('point %s %-20s %s%s' % (p, r['name'], 'pass' if r['passes'] else 'FAIL', ''.join('; %s: %d (%s)' % (k, len(v), ' '.join(v[:8])) for k, v in r['open'].items())))
    print('operands: %d leave their function, %d have a compiled relocation record; all recorded fields: %d' % (
        result['operands that leave their function'], result['of these with a compiled relocation record'], result['fields with a compiled relocation record']))
    n = result['compiled_names']
    print('compiled names: %d on %d code operands; %d reach one body each, %d generic ones several' % (
        n['names'], n['code operands with one'], n['names that reach one body'], len(n['generic names that reach several'])))
    print('support:', result['support_of_these_operands'])
    print('destinations:', result['destinations'])


def worse(old, new):
    """What the committed measurement says is closed and the new one does not."""
    out = []
    for p, r in old['points'].items():
        for why, items in new['points'][p]['open'].items():
            known = {x for v in r['open'].values() for x in v}
            out += ['point %s: %s: %s' % (p, why, x) for x in items if x not in known]
    return out


def main(args):
    if args not in (['--write'], ['--check'], ['--self-test'], ['--print']):
        raise SystemExit(__doc__)
    if args == ['--self-test']:
        import controls
        return controls.main()
    functions, destinations, result = measure(World(), supports())
    report(result)
    files = {'functions.tsv': text(FUNCTIONS, functions), 'destinations.tsv': text(DESTINATIONS, destinations),
             'measure.json': json.dumps(result, indent=1, sort_keys=True) + '\n'}
    if args == ['--write']:
        for name, value in files.items():
            (HERE / name).write_text(value)
    if args == ['--check']:
        old = json.loads((HERE / 'measure.json').read_text())
        if problems := worse(old, result):
            raise SystemExit('worse than the committed files:\n' + '\n'.join(problems))
        changed = [n for n, value in files.items() if (HERE / n).read_text() != value]
        before = {r['start']: r for r in table(HERE / 'functions.tsv')}
        now = {f[0] for f in functions}
        for start in sorted(now - before.keys()):
            print('counted since:', start)
        for start in sorted(before.keys() - now):
            print('no longer counted:', start)
        print('check passed;', 'the committed files are current' if not changed else 'nothing is worse, but the registry has moved: ' + ' '.join(changed))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
