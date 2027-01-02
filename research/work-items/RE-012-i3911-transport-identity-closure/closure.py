#!/usr/bin/env python3
"""Measure the seven points of the identity bar for the counted transport functions of node #115. See README.md.

A point passes only if its cause is settled: point 2 fails for a body that needs an edited library source, a library release that #115
contradicts or an added compiler pass; point 5 for a panic Location that only a probe compiled, for an operand whose compiled content is not
recorded or differs, for a pointer to a function that is not matched and for a data packet that was never rebuilt from start to end.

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

COMPONENT = 'transport'
LIST = ITEMS / 'RE-012-i3911-transport-binary-inventory/transport.tsv'
FILLED = ('RE-012-i3911-transport-relocations-final',)
PREDICTED = 'RE-006-node115-transport-4of4-dec24-read-fields-wave'
SERIES = 'RE-006-node115-transport-4of4-dec24-raw-equal-wave'
PLACED = ('RE-006-i3911-transport-dec24-own-window-placement', 'RE-006-i3911-transport-dec24-rate-window-placement')
# Data that cannot have a data window, with the packet that compares it with a compiled object.
POINTER_ONLY = {0x64c6ef8: 'RE-006-node115-transport-4of4-dec24-data-wave8'}
# Compiled names that stand for several functions: the mangling drops the type arguments, or the harness calls every message type the same.
NAMES_OF_SEVERAL = {
    '_ZN10serde_core3ser5impls85_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$core..net..ip_addr..Ipv4Addr$GT$9serialize': 'serializer',
    '_ZN5tokio7runtime7context14with_scheduler': 'closure',
    '_ZN30transport_limited_decode_wave212decode_value': 'message decoder',
    '_ZN8lz4_flex5block8compress17compress_internal': 'hash table and sink',
    '_ZN6anyhow5error72_$LT$impl$u20$core..convert..From$LT$E$GT$$u20$for$u20$anyhow..Error$GT$4from': 'error',
    '_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow': 'value',
    'GOT _ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow': 'value',
    '_ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$10find_block': 'message',
    '_ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$4push': 'message',
    '_ZN4core3ptr35drop_in_place$LT$messages..Task$GT$': 'stand-in message',
    '_ZN4core3ptr90drop_in_place$LT$tokio..sync..mpsc..unbounded..UnboundedReceiver$LT$messages..Task$GT$$GT$': 'stand-in message',
    '_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$$GT$9from_iter': 'item and iterator'}
# What a data window's packet did, if it compiled a call at chosen coordinates and not the operation that panics.
PROBES = ('RE-012-node115-m-transport-b', 'RE-001-node115-foundation-base-src-locations', 'RE-001-node115-foundation-dependency-locations',
          'RE-002-node115-lib-panic-locations', 'RE-002-i3929-elf-http-stack-locations', 'RE-002-i3929-elf-json-locations',
          'RE-001-node115-alloc-src-locations')
# The unmodified library sources of this repository that hold the panic sites of the node's library Locations.
# PollEvented::new and context::defer are track_caller functions: a panic in them names the line of the call.
LIBRARIES = {'tokio': 'src/net-utils/vendor/tokio-1.53.1', 'serde_json': 'src/global-constants/vendor/serde_json-1.0.152',
             'rmp-serde': 'src/node-runtime/vendor/rmp-serde-1.3.0', 'serde_core': 'src/node-runtime/vendor/serde_core-1.0.229'}
PANICS = re.compile(r'(assert!|panic!|unreachable!|unwrap\(|split_at\(|copy_within|expect\(|check_recursion!|depth_count!|borrow\(\)|PollEvented::new\(|context::defer\(|\{$)|[-+*]')
AUDIT = ITEMS / 'RE-001-node115-operand-content-audit/findings.tsv.xz'
# Compiled contents of operands that the audit has none for. LAID_OUT compiled matched functions at the file, line and column that #115
# records; its rules content and group start from a compiled Location that agrees in all three.
CONTENTS = ITEMS / 'RE-006-node115-transport-4of4-dec24-operand-content/records.json'
# Operands of which a compiled object of the same function names the same thing: field -> proof (code, data, import, jemalloc).
BINDINGS = ITEMS / 'RE-012-i3911-transport-compiled-operands/bindings.tsv'
PROOFS = {'code': 'read, the compiled function has equal code', 'data': 'read, the compiled content is equal',
          'import': 'read, the compiled name is the import', 'jemalloc': 'read, the allocator entry point of that name'}
LAID_OUT = ('RE-006-i3911-transport-dec24-own-window-placement',)
# Matched functions laid out at the source positions of #115 emit the remaining 32 panic Locations (95 + 20 = 115 operands).
SOURCE_POSITIONS = ITEMS / 'RE-006-node115-transport-4of4-dec24-source-positions/locations.tsv'
BLOCK_IN_PLACE = ITEMS / 'RE-012-i3911-transport-block-in-place-locations/records.json'
# Matched transport functions compiled in the same build with the real static and the matched function behind it (30 + 14 = 44 operands).
BUILD_MODE_CELL = ITEMS / 'RE-006-node115-transport-4of4-dec24-build-mode-cell/records.json'
STATICS_OTHERS = ITEMS / 'RE-012-i3911-transport-statics-others/operands.tsv'
KNOWN = ('equal', 'only a path or line difference')
# Data packets that must have been compiled again from start to end: the number of compiled sections in the log and in the records.
REBUILT = ('RE-012-node115-transport-named-data',)
STATUS = {'extent mismatch': 'not matched: extent mismatch', None: 'no window'}
DATA = ('.rodata', '.data.rel.ro', '.data')
FUNCTIONS = 'start bytes basis code window owner tag fields recorded compiled_fields unwind record'.split()
DESTINATIONS = 'address kind users first_user fields window bytes owner tag compare'.split()
LOCATIONS = 'address path line column operands packet compiled source_text'.split()
POINTS = {1: 'extents', 2: 'raw-equal', 3: 'relocation operands', 4: 'code destinations', 5: 'data destinations', 6: 'unwind records', 7: 'limits named'}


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


# The audit calls 30 operands to the build-mode cell 0x64f01c0 equal because this packet compiled the cell. The build of the transport function
# still has another initializer behind its own cell, as for the other stand-ins, so they count as different here.
BORROWED = 'record: RE-006-node115-transport-4of4-dec24-build-mode-initializer'


class World:
    """Everything the measurement reads. The controls change one attribute of it."""

    def __init__(self):
        import byte_progress
        import unwind_compare_115 as uc
        import unwind_registry
        self.uc, self.registry = uc, unwind_registry
        self.image, self.files = engine.Image(), engine.Files()
        self.counted = [(int(r['start'], 16), int(r['end'], 16), r['basis']) for r in table(LIST) if r['counted'] == 'yes']
        self.code = collections.defaultdict(list)
        for shard, doc in engine.shards():
            for w in doc.get('windows', ()):
                if w['target'] == 'node115':
                    self.code[w['start']].append(w)
        self.spans = sorted((w['start'], w['end']) for ws in self.code.values() for w in ws)
        rows = byte_progress.load_registry(ROOT, 'research/data-windows.json')['data_windows']
        self.data = sorted((w for w in rows if w['target'] == 'node115'), key=lambda w: (w['address'], w['size']))
        self.data_at = [w['address'] for w in self.data]
        self.frames = uc.Image(self.image.data, uc.TARGET_NAMES)
        # tools/unwind_registry.py computes the digest of every record it calls equal again from #115.
        self.equal = {a: r for a, r in unwind_registry.import_ledgers(self.frames).items() if r['result'] == 'equal'}

        self.builds = {int(a, 16): r for r in table(HERE / 'builds.tsv') for a in r['windows'].split()}
        self.placements = {r['packet']: r for r in table(HERE / 'placements.tsv')}
        with lzma.open(AUDIT, 'rt') as f:
            self.audit = {(int(r['window'], 16), int(r['field'])): 'differs' if r['basis'] == BORROWED else r['class'] for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)
                          if r['component'] == COMPONENT}
        for w in json.loads(CONTENTS.read_text(encoding="utf-8"))['windows']:
            for x in w['fields']:
                key = int(w['start'], 16), x['offset']
                if self.audit.get(key) not in (*KNOWN, 'differs'):
                    self.audit[key] = x['class']
        for w in json.loads(BUILD_MODE_CELL.read_text(encoding="utf-8"))['windows']:
            for off in w['operands']:
                self.audit[int(w['start'], 16), off] = 'equal'
        for r in table(STATICS_OTHERS):
            if r['compare result'] == 'equal outside fields':
                self.audit[int(r['function'], 16), int(r['field'])] = 'equal'
        self.bindings = {(int(r['function'], 16), int(r['field'])): (r['dest'], r['proof']) for r in table(BINDINGS) if r['proof'] in PROOFS}
        self.logs = {p: (ITEMS / p / 'offline.log').read_text(encoding="utf-8") for p in REBUILT}
        self.sections = {p: sum(len(r['harness']) for r in json.loads((ITEMS / p / 'records.json').read_text(encoding="utf-8"))) for p in REBUILT}
        self.laid_out = {x['value'] - x['addend'] for p in LAID_OUT for r in json.loads((ITEMS / p / 'records.json').read_text(encoding="utf-8"))['records']
                         for x in r['fields'] if x['rule'] in ('content', 'group') and x['equal']}
        self.laid_out |= {int(r['address'], 16) for r in table(SOURCE_POSITIONS)}
        self.laid_out |= {int(s[1], 16) for w in json.loads(BLOCK_IN_PLACE.read_text(encoding="utf-8"))['windows'].values() for s in w['sites']}

        # The unwind packets of this component keep where the compiled body has relocations, without their type.
        self.places = collections.defaultdict(set)
        for folder in sorted(ITEMS.glob('RE-006-node115-transport-*unwind*')):
            for r in json.loads((folder / 'records.json').read_text(encoding="utf-8")):
                self.places[int(r['start'], 16)] |= {off for off, width in r['fields'] if width == 4}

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

    def load(self, w, off, target):
        """Whether a compiled body of this window has the unrelaxed load that the linker turns into the immediate at this offset."""
        size = w['end'] - w['start']
        for row in self.files.chain(w):
            if row.get('end', w['end']) - row.get('start', w['start']) != size:
                continue
            body = self.files.body(row['source'], row['source'].get('length', size))
            bodies = [body] if len(body) == size else []
            unlinked = ITEMS / row['source']['path'].split('/')[2] / 'unlinked.bin'
            if unlinked.is_file():
                blob = unlinked.read_bytes()
                at = blob.find(target[:16])
                while at >= 0:
                    bodies.append(blob[at:at + size])
                    at = blob.find(target[:16], at + 1)
            for b in bodies:
                if len(b) == size and b[off - 3:off + 4] != target[off - 3:off + 4] and b[off - 2] == 0x8b and b[off - 1] & 0xc7 == 5:
                    rewritten = engine.rewrite(b, {'offset': off, 'relaxation': 'gottpoff-ie-le'})
                    if all(target[i] == v for i, v in rewritten.items()):
                        return True
        return False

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
        for off in self.places[w['start']] - out.keys():
            out[off] = {'offset': off, 'kind': None}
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
        for found in lists(home):
            if {x['offset'] for x in found} <= operands.keys():
                for x in found:
                    out.setdefault(x['offset'], x)
    return out


def supports():
    """(window, field) -> how the destination of a filled field was obtained, strongest first; {} where no packet says."""
    out = {}
    for name in FILLED:
        for r in json.loads((ITEMS / name / 'comparison.json').read_text(encoding="utf-8"))['records']:
            for off, kind, addend, va, final, cls, basis, note in r['fields']:
                out[r['start'], off] = 'predicted' if basis != 'read' else {'nothing else': 'read', None: 'read'}.get(note, 'read, ' + str(note))
    blind = set()
    for folder in sorted(ITEMS.glob(SERIES + '*')):
        for r in json.loads((folder / 'records.json').read_text(encoding="utf-8")):
            blind |= {(int(r['start'], 16), int(x['offset'])) for x in r['fields'] if x.get('rule') != 'read'}
    for name in PLACED:
        for r in json.loads((ITEMS / name / 'records.json').read_text(encoding="utf-8"))['records']:
            start = r['start'] if isinstance(r['start'], int) else int(r['start'], 16)
            blind |= {(start, x['offset']) for x in r['fields'] if x.get('equal') is True}
    for folder in sorted(ITEMS.glob(PREDICTED + '*')):
        for r in json.loads((folder / 'records.json').read_text(encoding="utf-8"))['windows']:
            blind |= {(int(r['start'], 16), x['offset']) for x in r['fields'] if x.get('equal') is True}
    for key in blind:
        if out.get(key) != 'predicted':
            out[key] = 'placed blind'
    return out


def location(image, va):
    """(path, line, column) if a panic Location of the node starts here."""
    at = image.relative(va) if image.section(va) == '.data.rel.ro' else None
    if at is None or image.section(at) != '.rodata':
        return None
    size, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    if not (4 < size < 250 and 0 < line < 1 << 16 and 0 < column < 1 << 10):
        return None
    path = image.read(at, size)
    return (path.decode(), line, column) if path.endswith(b'.rs') else None


def site(path, line, column):
    """The text of the unmodified library source at a Location, if a panic can come from there; '' otherwise."""
    name, _, inner = path.partition('/z_vendor/')[2].partition('/')
    if name not in LIBRARIES:
        return ''
    lines = (ROOT / LIBRARIES[name] / inner).read_text(encoding="utf-8").split('\n')
    text = lines[line - 1][column - 1:] if line <= len(lines) else ''
    return text[:40].strip() if PANICS.search(text) else ''


def first_with(world, row, start, size, offsets):
    """The packet of the oldest row in the chain whose body already holds #115's value in these fields."""
    want, found = world.image.read(start, size), None
    for old in world.files.chain(row):
        if old.get('end', row['end']) - old.get('start', start) != size:
            continue
        body = world.files.body(old['source'], old['source'].get('length', size))
        if len(body) == size and all(body[o:o + 4] == want[o:o + 4] for o in offsets):
            found = old['source']['path'].split('/')[2]
    return found


def needed(build):
    """What the label and the source_kind of a row must say about its build."""
    return build['flags'].split() + ([] if build['kind'] == 'flag' else [build['kind']])


def plain(symbol):
    """A compiled symbol without crate hashes and unit suffixes, or None for a name that says nothing."""
    s = re.sub(r'^\.text\.(unlikely\.)?', '', symbol)
    s = re.sub(r'\.llvm\.\d+$', '', s)
    s = re.sub(r'17h([0-9a-f]{16}|<hash>)?E?$', '', s)
    s = re.sub(r'Cs[0-9a-zA-Z]{1,14}_', 'Cs_', s)
    return s if s and not s.startswith(('anon', '.', 'fn', 'GOT anon')) else None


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


def measure(world, support):
    image, bad = world.image, {p: collections.defaultdict(list) for p in POINTS}
    functions, count, basis = [], collections.Counter(), collections.Counter()
    users, fields_to = collections.defaultdict(set), collections.Counter()
    seen, called = set(), collections.defaultdict(lambda: collections.defaultdict(list))
    fields, own, content, unusual = {}, collections.defaultdict(list), collections.defaultdict(collections.Counter), collections.Counter()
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
            functions.append([name, size, why, 'none'] + [''] * 8)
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
        build = world.builds.get(start)
        if build:
            unusual[build['kind']] += 1
            if build['kind'] != 'flag':
                bad[2]['equal only with ' + build['kind']].append(name)
            if any(word not in w[k] for word in needed(build) for k in ('label', 'source_kind')):
                bad[7]['unusual build not named in the registry row'].append(name)

        # Every operand that leaves the function, whether or not a relocation record lists it.
        operands, listing = engine.decode(body, start)
        blocks = {at for at, *_ in listing}
        compiled, out, recorded = world.compiled_fields(w, operands), 0, 0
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
            if form not in ('rip', 'branch'):
                value = struct.unpack_from('<i', body, off)[0]
                if form == 'imm' and mnemonic == 'mov' and body[off - 2] == 0xc7 and value < -8 and image.tls[0] <= image.tp + value < image.tls[1]:
                    count['thread-local immediates'] += 1
                    if x is None:
                        count['of these recorded only by the bytes of the compiled load'] += 1
                        if not world.load(w, off, body):
                            bad[3]['thread-local operand without a compiled record'].append('%s+%d' % (name, off))
                continue
            va = start + after + struct.unpack_from('<i', body, off)[0]
            if start <= va < end:
                continue
            out, recorded = out + 1, recorded + (x is not None)
            to, kind = destination(world, va)
            fields_to[to, kind] += 1
            users[to, kind].add(start)
            if kind == 'function' and x and x.get('symbol') and plain(x['symbol']):
                called[plain(x['symbol'])][image.starts[to], min(image.copies(to))].append('%s+%d' % (name, off))
            symbol = plain(x['symbol']) if x and x.get('symbol') else None
            fields[start, off] = to, kind, symbol
            if (start, off) not in support:
                own[start].append(off)
            if kind in DATA or kind == '.bss':
                content[to][world.audit.get((start, off), 'window not in the audit')] += 1
                if world.audit.get((start, off)) == 'differs':
                    bad[5]['operand to an object whose function is a stand-in in the build'].append('%s+%d' % (name, off))
                elif world.audit.get((start, off)) not in KNOWN:
                    bad[5]['operand without recorded compiled content'].append('%s+%d' % (name, off))
        for off in compiled.keys() - operands.keys():
            bad[3]['recorded field is not an operand'].append('%s+%d' % (name, off))
        count['operands that leave their function'] += out
        count['of these with a compiled relocation record'] += recorded

        digest = world.registry.frame_digest(world.frames.frame(start))
        row = world.equal.get(start)
        packet = row['evidence'].split('/')[2] if row and row['record'] == digest else None
        if packet is None:
            bad[6]['no equal verdict for the record of #115'].append(name)
        functions.append([name, size, why, state, w['id'], w['component'], w.get('dependency', ''), out, recorded, len(compiled), packet or 'open', digest])

    # How each destination was obtained. A field of the matching packet counts as read unless that packet states that it did not read it.
    how = {}
    for start, offsets in own.items():
        w = world.code[start][0]
        packet = first_with(world, w, start, w['end'] - start, offsets)
        rule = world.placements.get(packet, {'reads': 'unknown packet ' + str(packet)})['reads']
        for off in offsets:
            how[start, off] = 'placed without reading, says its packet' if rule == 'no' else 'read' if rule == 'yes' else rule
    how = {k: support.get(k) or how[k] for k in fields}
    sure = collections.defaultdict(set)
    for k, (to, kind, symbol) in fields.items():
        if kind == 'function' and symbol and not how[k].startswith('read'):
            sure[symbol].add(to)
    for k, (to, kind, symbol) in fields.items():
        if how[k].startswith('read'):
            if kind == 'import':
                how[k] = 'read, the compiled name is the import' if symbol and symbol.removeprefix('GOT ') == to else 'read, import'
            elif symbol and sure.get(symbol) == {to}:
                how[k] = 'read, the compiled name is placed there elsewhere'
            elif world.audit.get(k) == 'equal':
                how[k] = 'read, the compiled content is equal'
            elif k in world.bindings and world.bindings[k][0] == (hex(to) if isinstance(to, int) else to):
                how[k] = PROOFS[world.bindings[k][1]]
            else:
                how[k] = 'read, nothing else'
    basis = collections.Counter(how.values())

    places, laid_out = [], {location(image, a) for a in world.laid_out if image.section(a) == '.data.rel.ro'}
    for (to, kind), who in sorted(users.items(), key=str):
        where = location(image, to) if kind == '.data.rel.ro' else None
        w = world.cover(to) if kind in DATA else None
        if where and w:
            packet, seen_equal = w['evidence'].split('/')[2], content[to]['equal']
            text_there = site(*where)
            if packet not in PROBES:
                state = 'operation compiled by the packet of the window'
            elif seen_equal:
                state = 'emitted by a transport build'
            elif text_there:
                state = 'probe; the library source has the panic there'
            elif where in laid_out:
                state = 'emitted by matched source laid out at the position of #115'
            else:
                state = 'probe only'
                bad[5]['panic Location that only a probe compiled'].append(hex(to))
            places.append([hex(to), *where, fields_to[to, kind], packet, state, text_there])
    places.sort(key=lambda r: int(r[0], 16))

    for packet, log in world.logs.items():
        if sum(map(int, re.findall(r'^(\d+) recorded sections rebuilt equal$', log, re.M))) != world.sections[packet]:
            bad[5]['packet never rebuilt from start to end'].append(packet)

    rows = []
    pointers = collections.Counter()
    checked = set()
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
            if w['id'] not in checked:
                checked.add(w['id'])
                for va in range(w['address'], w['address'] + w['size']):
                    aim = image.relative(va)
                    if aim is None or image.section(aim) != '.text':
                        continue
                    hit = world.code.get(aim, [])
                    state = world.state(hit[0]) if len(hit) == 1 and aim in image.starts else None
                    pointers[STATUS.get(state, 'matched')] += 1
                    if state in STATUS:
                        bad[5]['pointer to a function that is not matched'].append('%#x -> %#x' % (va, aim))
            source = world.files.body(w['source'], w['size'])
            same = source == image.read(w['address'], w['size'])
            if not same:
                bad[5]['data window differs'].append(hex(to))
            rows.append(line + [w['id'], w['size'], w['component'], w.get('dependency', ''), 'equal' if same else 'differs'])
        else:
            bad[4 if 'function' in kind or 'GOT' in kind or 'plt' in kind else 5][kind].append(hex(to) if isinstance(to, int) else to)
            rows.append(line + [''] * 5)
    # One compiled name must not lead to functions with different code, unless the name leaves out what distinguishes them.
    split = {s: v for s, v in called.items() if len(v) > 1}
    for s in split.keys() - NAMES_OF_SEVERAL.keys():
        bad[3]['one compiled name, functions with different code'].append(s)
    kinds = collections.Counter((r[1], r[9] or 'named') for r in rows)
    result = {
        'functions': len(world.counted), 'bytes': sum(e - s for s, e, _ in world.counted),
        'raw_equal': sum(f[3] == 'raw-equal' for f in functions), 'equal_outside_fields': sum(f[3] == 'equal outside fields' for f in functions),
        **dict(sorted(count.items())),
        'compiled_names': {'code operands with one': sum(len(p) for v in called.values() for p in v.values()), 'names': len(called),
                           'names that reach one body': len(called) - len(split), 'generic names that reach several': sorted(split)},
        'support_of_these_operands': dict(sorted(basis.items())),
        'destinations': {'%s, %s' % k: n for k, n in sorted(kinds.items())},
        'data_operands': dict(sorted(sum(content.values(), collections.Counter()).items())),
        'locations': {k: [sum(r[6] == k for r in places), sum(r[4] for r in places if r[6] == k)] for k in sorted({r[6] for r in places})},
        'pointers_to_functions_in_used_data': dict(sorted(pointers.items())),
        'unusual_builds': dict(sorted(unusual.items())),
        'points': {str(p): {'name': POINTS[p], 'passes': not bad[p], 'open': {k: sorted(v) for k, v in sorted(bad[p].items())}} for p in POINTS}}
    return functions, rows, result, places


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
    print('thread-local immediates: %d, of these %d recorded only by the compiled load' % (
        result.get('thread-local immediates', 0), result.get('of these recorded only by the bytes of the compiled load', 0)))
    print('data operands:', result['data_operands'])
    print('panic Locations [objects, operands]:', result['locations'])
    print('pointers to functions in the data windows used:', result['pointers_to_functions_in_used_data'])
    print('windows with an unusual build:', result['unusual_builds'])
    print('destinations:', result['destinations'])


def provenance(world):
    """builds.tsv and placements.tsv quote the packets they speak about; the quotes must be there."""
    for r in table(HERE / 'builds.tsv') + table(HERE / 'placements.tsv'):
        if r['quote'] and r['quote'] not in ' '.join((ITEMS / r['packet'] / r['file']).read_text(encoding="utf-8").split()):
            raise SystemExit('%s/%s does not say: %s' % (r['packet'], r['file'], r['quote']))
    if missing := world.builds.keys() - {a for a, *_ in world.counted}:
        raise SystemExit('builds.tsv names functions that are not counted: ' + ' '.join(map(hex, sorted(missing))))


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
    world = World()
    provenance(world)
    functions, destinations, result, places = measure(world, supports())
    report(result)
    files = {'functions.tsv': text(FUNCTIONS, functions), 'destinations.tsv': text(DESTINATIONS, destinations), 'locations.tsv': text(LOCATIONS, places),
             'measure.json': json.dumps(result, indent=1) + '\n'}
    if args == ['--write']:
        for name, value in files.items():
            (HERE / name).write_text(value, encoding="utf-8")
    if args == ['--check']:
        old = json.loads((HERE / 'measure.json').read_text(encoding="utf-8"))
        if problems := worse(old, result):
            raise SystemExit('worse than the committed files:\n' + '\n'.join(problems))
        changed = [n for n, value in files.items() if (HERE / n).read_text(encoding="utf-8") != value]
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
