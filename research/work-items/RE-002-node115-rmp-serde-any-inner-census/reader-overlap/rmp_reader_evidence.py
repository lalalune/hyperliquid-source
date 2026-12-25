"""RE-002 #3929. Recover shared compiler inputs of six #115 reader reports."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from byte_progress import compare
from elf_index import sections

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DECODER = 'RE-010-alt-action-deserializers/'
ARCHIVE = 'RE-005-node115-reuse-callee-audit/first-decoder-record.json'
SEEDS = 'RE-002-node115-json-reader-seeds-link/'
REPORTS = {
    ARCHIVE: '30b445bf23d8cb93bae9291111affe0a0fc19bf28b2af3e3defd7e5d142e94ba',
    # This report grows whenever its owner registers more decoders. None: the registry's current pin
    # authenticates it, and same() still ties every repeated row to this census's own bytes.
    DECODER + 'comparison.json': None,
    SEEDS + 'linked-comparison.json': 'ec54876c9a4802dab7eecd2a3c6b58df3d33f32efbe737d863475506d8f090a8',
    'RE-002-node115-elf-rmp-action-readers/records.json': '8b18e42739fe05c54dfa9e4dffaea4fd036d1c5236f135d529a690c0db7e8e80',
    'RE-002-node115-elf-rmp-message-readers/records.json': 'a963043e700098ce2042279d9c52c35f85b72e8bac4a0fa9cea00a6baa5a0e4a',
    'RE-002-node115-elf-rmp-struct-readers/records.json': 'aef5a51ead7ececa8f5714095dba0f250adc763e29a3582fd79e30cf691fb807',
}


def digest(data):
    return sha256(data).hexdigest()


class ReaderEvidence:
    """One scan. Any absent proof leaves the peer interval occupied."""

    def __init__(self, root, packet, registry, prefix):
        self.root = root
        self.base = f'research/work-items/{packet.name}/'
        self.pins = registry.get('evidence_sha256', {})
        moves_dir = root / 'research/work-items/RE-001-node115-four-list-owner-moves'
        if not moves_dir.is_dir():
            moves_dir = Path(__file__).resolve().parents[2] / 'RE-001-node115-four-list-owner-moves'
        sys.path.insert(0, str(moves_dir))
        from owner_moves import before  # the owners of the day these records were made
        self.active = {(w['start'], w['end']): w for w in before(registry['windows'])
                       if w['id'].startswith(prefix)}
        self.files = {}
        self.docs = {}
        self.direct = {}
        self.mine = None

    def pinned(self, path):
        if path not in self.files:
            pin = self.pins[path]
            file = (self.root / path).resolve()
            if not file.is_relative_to(self.root):
                raise ValueError(path)
            data = file.read_bytes()
            if digest(data) != pin:
                raise ValueError(path)
            self.files[path] = data
        return self.files[path]

    def record(self, ref):
        path = ref['path']
        if path not in self.docs:
            self.docs[path] = json.loads(self.pinned(path))
        row = self.docs[path]
        for index in ref['pointer']:
            row = row[index]
        return row

    def originals(self):
        self.mine = {}
        self.image = (self.root / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.image) != TARGET:
            raise ValueError('wrong target')
        self.areas = {s['name']: s for s in sections(self.image)}
        path = self.base + 'census.json'
        rows = self.record(dict(path=path, pointer=['windows']))
        self.mine = {(w['start'], w['end']): (i, w) for i, w in enumerate(rows)}

    def read(self, name, va, size):
        area = self.areas[name]
        pos = va - area['address']
        if not 0 <= pos <= area['size'] - size:
            raise ValueError(name)
        start = area['offset'] + pos
        return self.image[start:start + size]

    def owner(self, key):
        """Follow inline and archived replacements back to the census slice."""
        i, own = self.mine[key]
        start, end = key
        n = end - start
        target = self.read('.text', start, n)
        live = self.active[key]
        identity = dict(id=own['id'], start=start, end=end, target='node115',
                        component='foundation', target_body_sha256=digest(target))
        if any(live[k] != v for k, v in identity.items()):
            return None
        row = live
        while True:
            if any(row[k] != v for k, v in identity.items() if k in row):
                return None
            self.pinned(row['evidence'])
            ref = row['source']
            off = ref['offset']
            body = self.pinned(ref['path'])[off:off+n]
            if (ref['encoding'] != 'binary' or ref.get('length', n) != n or off < 0
                    or len(body) != n or digest(body) != ref['body_sha256']):
                return None
            fields = []
            if link := row.get('relocations'):
                if link['path'] != row['evidence'] or link['pointer'][-1] != 'relocations':
                    return None
                placed = self.record(dict(path=link['path'], pointer=link['pointer'][:-1]))
                if (any(placed[k] != identity[k] for k in ('start', 'end', 'id'))
                        or placed['source_body_sha256'] != ref['body_sha256']
                        or placed.get('target_body_sha256', digest(target)) != digest(target)):
                    return None
                fields = placed['relocations']
            else:
                path = row['evidence']
                if path not in self.direct:
                    records = self.record(dict(path=path, pointer=['records']))
                    self.direct[path] = {r['id']: r for r in records if 'id' in r}
                placed = self.direct[path][own['id']]
                # The storage rebuilds omit the registry relocation key for
                # exact placements. Their reports use source_body_sha256
                # and one serializes the two addresses as hex strings.
                if path in ('research/work-items/RE-009-i3910-serde35/comparison.json',
                            'research/work-items/RE-009-i3910-helpers41/comparison.json',
                            'research/work-items/RE-009-i3910-rmp37/comparison.json'):
                    doc = self.docs[path]
                    if (placed['id'] != own['id'] or doc.get('node115_sha256', doc.get('target_sha256')) != TARGET
                            or placed['relocations'] != [] or placed['source_body_sha256'] != digest(target)
                            or placed['target_body_sha256'] != digest(target)
                            or placed['start'] not in (start, hex(start))
                            or placed['end'] not in (end, hex(end))
                            or placed['length'] != n or placed['source_offset'] != off):
                        return None
                elif ('relocations' not in row or placed['sha256'] != digest(target)
                        or placed.get('target_body_sha256', digest(target)) != digest(target)
                        or placed.get('start', start) != start or placed.get('end', end) != end
                        or placed.get('length', n) != n
                        or placed.get('offset', placed.get('source_offset')) != off):
                    return None
            if not compare(body, target, fields)['relocation_qualified']:
                return None
            if 'prior_candidate' not in row:
                break
            row = row['prior_candidate']
            if 'path' in row:
                row = self.record(row)
        path = self.base + 'census.json'
        if (row['evidence'] != path or row['relocations'] != dict(path=path, pointer=['windows', i, 'relocations'])
                or ref != dict(path=self.base + 'bodies.bin', encoding='binary',
                               offset=own['source_body_offset'], body_sha256=own['source_body_sha256'])
                or own['source_body_len'] != n):
            return None
        return own, body, target

    def model_fields(self, start, target, expected, fields):
        if len(expected) != len(fields):
            return False
        for a, b in zip(expected, fields):
            if (a['offset'], a['width'], a['type']) != (b['offset'], 4, b['kind']):
                return False
            if a['addend'] == b['addend']:
                continue
            # A section-relative PC32 table addend can differ from one
            # relative to the table symbol. Bind every jump to the ELF.
            if b['kind'] != 2 or b['addend'] != -4 or not b.get('table'):
                return False
            pos = b['offset']
            va = start + pos + 4 + struct.unpack_from('<i', target, pos)[0]
            table = self.read('.rodata', va, 4 * len(b['table']))
            if [va + x - start for x, in struct.iter_unpack('<i', table)] != b['table']:
                return False
        return True

    def same(self, name, doc, r, own, body, target):
        n = len(body)
        fields = own['relocations']
        if name in (ARCHIVE, DECODER + 'comparison.json'):
            src = doc['sources'][r['source']]
            pack = self.pinned('research/work-items/' + DECODER + 'bodies.bin')
            if name == ARCHIVE:
                pack = pack[:1452405]
                if digest(pack) != '29adbdb9d0015a0ce9248fa7f0fb4a693ef7878b96731f123d6e09381897a2b4':
                    return False
            off = src['source_offset']
            return (pack[off:off+n] == body and src['source_body_sha256'] == digest(body)
                    and src['relocations'] == [dict(offset=f['offset'], width=f['width'],
                        kind=f['type'], addend=f['addend']) for f in fields])
        if r['sha256'] != digest(target):
            return False
        if name == SEEDS + 'linked-comparison.json':
            base = 'research/work-items/' + SEEDS
            src = self.pinned(base + 'source-code.bin')
            linked = self.pinned(base + 'linked-code.bin')
            a, b = r['source_offset'], r['offset']
            return (r['new'] is False and r['id'] == own['id'] and r['length'] == n
                    and r['source_sha256'] == digest(body) and r['source_symbol'] == own['source_symbol']
                    and src[a:a+n] == body and linked[b:b+n] == target
                    and fields == [dict(offset=o, width=4, type=k, addend=v) for o, k, v, _ in r['fields']])
        model = doc['models'][r['model']]
        return (bytes.fromhex(model['body']) == body and r['raw_equal'] == own['raw_equal_bytes']
                and self.model_fields(r['start'], target, fields, model['fields']))

    def repeats(self, path, raw, doc):
        name = path.parent.name + '/' + path.name
        pin = self.pins.get('research/work-items/' + name)
        if (name not in REPORTS or path != self.root / 'research/work-items' / name
                or digest(raw) != (REPORTS[name] or pin) or doc['target_sha256'] != TARGET
                or (name != ARCHIVE and pin != (REPORTS[name] or pin))):
            return set()
        repeated = set()
        for index, row in enumerate(doc['records']):
            key = (row['start'], row['end'])
            if key not in self.active:
                continue
            try:
                if self.mine is None:
                    self.originals()
                match = self.owner(key)
                if match and self.same(name, doc, row, *match):
                    repeated.add(index)
            except (OSError, ValueError, KeyError, IndexError, TypeError):
                continue
        return repeated
