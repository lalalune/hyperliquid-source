"""RE-001. Verify action reader reports of existing #115 Wave 3/4 visitors."""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from byte_progress import compare
from rmp_reader_evidence import ReaderEvidence, TARGET, digest

ACTIONS = 'RE-002-node115-elf-rmp-action-readers'
LINKS = 'research/work-items/RE-007-alt-serde-visitor-links/comparison.json'
DEX = 'research/work-items/RE-001-i3920-dex-registry-relocations/comparison.json'


def destination(start, body, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


class VisitorReports(ReaderEvidence):
    """Require a chain from a live placement through its prior census to the model."""

    def __init__(self, root, packet, registry, prefix, load_sections, verify_table):
        super().__init__(root, packet, registry, prefix)
        self.prefix = prefix
        self.load_sections = load_sections
        self.verify_table = verify_table

    def repeats(self, path, raw, doc):
        if path.parent.name != ACTIONS or path.name != 'records.json':
            return set()
        return super().repeats(path, raw, doc)

    def originals(self):
        self.mine = {}
        self.image = (self.root / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.image) != TARGET:
            raise ValueError('wrong ELF')
        text, ro, dr, rel = self.load_sections(self.image)
        self.areas = {'.text': text, '.rodata': ro}
        self.tables = ro, dr, rel
        rows = self.record(dict(path=self.base + 'census.json', pointer=['records']))
        self.mine = {(r['start'], r['end']): (i, r) for i, r in enumerate(rows)}

    def placement(self, live, original, body, target):
        path = live['evidence']
        if path not in (LINKS, DEX):
            return False
        if path not in self.direct:
            doc = self.record(dict(path=path, pointer=[]))
            if doc['target']['sha256'] != TARGET:
                return False
            self.direct[path] = {r['id']: (i, r) for i, r in enumerate(doc['records'])}
        i, row = self.direct[path][live['id']]
        if (any(row[k] != live[k] for k in ('component', 'start', 'end'))
                or row.get('unlinked_sha256', row.get('prior_body_sha256')) != digest(body)):
            return False
        off = row['source_offset']
        src = dict(path=str(Path(path).with_name('placed.bin')), encoding='binary',
                   offset=off, body_sha256=row['source_body_sha256'])
        if path == DEX:
            src['length'] = len(target)
            if row['prior_evidence'] != self.base + 'census.json' or row['target_body_sha256'] != digest(target):
                return False
        left = row['relocations']
        link = dict(path=path, pointer=['records', i, 'relocations']) if left else None
        if off < 0 or live['source'] != src or live.get('relocations') != link:
            return False
        placed = self.pinned(src['path'])[off:off+len(target)]
        if digest(placed) != src['body_sha256']:
            return False
        # Reapply only the recorded placements. Preserve every unresolved field.
        fields = {f['offset']: f for f in original['relocations']}
        rebuilt = bytearray(body)
        for binding in row['placed']:
            at = binding['offset']
            field = fields.pop(at)
            dest = binding['destination']
            if isinstance(dest, str):
                dest = int(dest, 16)
            struct.pack_into('<i', rebuilt, at, dest - live['start'] - at + field['addend'])
        if rebuilt != placed or list(fields.values()) != left:
            return False
        after = compare(placed, target, left)
        return (after['relocation_qualified'] and not after.get('relaxations')
                and after['raw_equal'] == row['raw_equal'])

    def owner(self, key):
        i, row = self.mine[key]
        start, end = key
        target = self.read('.text', start, end - start)
        live = self.active[key]
        while live['evidence'].endswith(('-relocations-final/comparison.json', '-relocation-fields/records.json')):  # relocation fields filled later
            live = live['prior_candidate']
        prior = live['prior_candidate']
        ident = self.prefix + row['component'] + '-' + format(start, 'x')
        identity = dict(id=ident, component=row['component'], target='node115', start=start, end=end,
                        target_body_sha256=digest(target))
        if any(live[k] != v or prior[k] != v for k, v in identity.items()):
            return None
        path = self.base + 'census.json'
        off = row['source_offset']
        if (off < 0 or 'dependency' in live or 'dependency' in prior or prior['evidence'] != path
                or row['bytes'] != len(target) or row['target_body_sha256'] != digest(target)
                or prior['relocations'] != dict(path=path, pointer=['records', i, 'relocations'])
                or prior['source'] != dict(path=self.base + 'bodies.bin', encoding='binary',
                                           offset=off, body_sha256=row['source_body_sha256'])):
            return None
        body = self.pinned(prior['source']['path'])[off:off+len(target)]
        if len(body) != len(target) or digest(body) != row['source_body_sha256']:
            return None
        before = compare(body, target, row['relocations'])
        if (not before['relocation_qualified'] or before.get('relaxations')
                or not self.placement(live, row, body, target)):
            return None
        return row, body, target

    def error_kind(self, va):
        # The two #115 calling conventions load both Rust formatting strings
        # via RIP-relative LEA, into RSI or RDI respectively.
        for opcode, offsets in ((b'\x48\x8d\x35', (42, 103)), (b'\x48\x8d\x3d', (41, 117))):
            code = self.read('.text', va, offsets[-1]+7)
            if not all(code[o:o+3] == opcode for o in offsets):
                continue
            for kind in (b'field', b'variant'):
                prefix = b'unknown ' + kind + b' \x60'
                marker = bytes([len(prefix)]) + prefix + b'\xc0'
                if all(self.read('.rodata', destination(va, code, o+3), len(marker)) == marker for o in offsets):
                    return kind
        return None

    def same(self, name, doc, r, own, body, target):
        model = doc['models'][r['model']]
        fields = model['fields']
        source = self.pinned('research/work-items/' + ACTIONS + '/bodies.bin')
        off = sum(len(m['body']) // 2 for m in doc['models'][:r['model']])
        if (r['own'] is not True or r['sha256'] != digest(target)
                or '::' + own['method'] + '::' not in model['role']
                or bytes.fromhex(model['body']) != body or source[off:off+len(body)] != body
                or r['raw_equal'] != sum(a == b for a, b in zip(body, target))
                or r['outside'] != len(body) - 4 * len(fields)
                or own['relocations'] != [dict(offset=f['offset'], kind=f['kind'], width=4,
                                               addend=f['addend']) for f in fields]):
            return False
        words = [item for s in own['strings'] for item in (dict(bytes=s.encode().hex()), dict(value=len(s.encode())))]
        start = own['start']
        found = called = False
        for field in fields:
            at = field['offset']
            va = destination(start, target, at)
            if 'words' in field:
                if field['words'] != words or va != own['table_va']:
                    return False
                found = self.verify_table(self.image, *self.tables, va, own['strings'])
            if 'table' in field:
                jumps = self.read('.rodata', va, len(field['table']) * 4)
                if [va + x - start for x, in struct.iter_unpack('<i', jumps)] != field['table']:
                    return False
            if field.get('role', '').endswith('::unknown_field'):
                called = target[at-1] == 0xe8 and self.error_kind(va) == b'field'
        return found and called
