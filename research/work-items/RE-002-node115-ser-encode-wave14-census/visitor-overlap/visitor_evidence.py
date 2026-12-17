"""RE-002 #3929. Authenticate repeated #115 serde_core Visitor comparisons."""
import csv
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from byte_progress import compare
from elf_index import sections
from rmp_reader_evidence import ReaderEvidence, TARGET, digest


class VisitorEvidence(ReaderEvidence):
    """The visitor censuses use records without ids and two TSV placement formats."""

    def originals(self):
        self.image = (self.root / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.image) != TARGET:
            raise ValueError('wrong target')
        self.areas = {s['name']: s for s in sections(self.image)}
        doc = self.record(dict(path=self.base + 'census.json', pointer=[]))
        if doc['target']['sha256'] != TARGET:
            raise ValueError('wrong census target')
        self.prefix = doc['window_prefix']
        self.mine = {(w['start'], w['end']): (i, w) for i, w in enumerate(doc['records'])}

    def placement(self, row, ident, unlinked, target):
        """Check one placed or partially placed copy against its own archived evidence."""
        ref, path = row['source'], row['evidence']
        n, off = len(target), ref['offset']
        if (off < 0 or ref['length'] != n or ref['encoding'] != 'binary'
                or Path(ref['path']).parent != Path(path).parent):
            return False
        body = self.pinned(ref['path'])[off:off+n]
        if len(body) != n or digest(body) != ref['body_sha256']:
            return False
        if path.endswith('/predictions.tsv'):
            if path not in self.direct:
                lines = self.pinned(path).decode().splitlines()
                self.direct[path] = {int(r['start'], 16): r for r in csv.DictReader(lines, delimiter='\t')}
            placed = self.direct[path][row['start']]
            return (row['relocations'] is None and body == target
                    and int(placed['length']) == n and int(placed['offset']) == off
                    and int(placed['unequal_bytes']) == 0
                    and placed.get('sha256', digest(body)) == digest(body))
        if path not in self.direct:
            doc = self.record(dict(path=path, pointer=[]))
            if doc['target_sha256'] != TARGET:
                return False
            self.direct[path] = {r['id']: r for r in doc['records']}
        placed = self.direct[path][ident]
        if (placed['start'] != row['start'] or placed.get('end', row['end']) != row['end']
                or placed.get('length', n) != n or placed.get('unlinked_sha256', unlinked) != unlinked
                or placed.get('offset', placed.get('source_offset')) != off
                or placed.get('sha256', placed.get('source_body_sha256')) != digest(body)):
            return False
        if link := row['relocations']:
            if (link['path'] != path or link['pointer'][-1] != 'relocations'
                    or self.record(dict(path=path, pointer=link['pointer'][:-1])) != placed):
                return False
            return compare(body, target, placed['relocations'])['relocation_qualified']
        return not placed.get('relocations') and body == target

    def owner(self, key):
        i, own = self.mine[key]
        start, end = key
        n = end - start
        target = self.read('.text', start, n)
        ident = self.prefix + format(start, 'x')
        identity = dict(id=ident, target='node115', component='foundation', start=start, end=end,
                        target_body_sha256=digest(target), dependency='vendored-crates')
        unlinked = own['source_body_sha256']
        row = self.active[key]
        if any(row[k] != v for k, v in identity.items()):
            return None
        seen = set()
        while 'prior_candidate' in row:
            if (row['evidence'] in seen or any(row[k] != v for k, v in identity.items())
                    or not self.placement(row, ident, unlinked, target)):
                return None
            seen.add(row['evidence'])
            row = row['prior_candidate']
            if 'path' in row:
                row = self.record(row)
        path = self.base + 'census.json'
        off = own['source_offset']
        if (any(row[k] != v for k, v in identity.items() if k in row)
                or row['evidence'] != path or own['target_body_sha256'] != digest(target)
                or row['relocations'] != dict(path=path, pointer=['records', i, 'relocations'])
                or row['source'] != dict(path=self.base + 'bodies.bin', encoding='binary',
                                         offset=off, body_sha256=unlinked)
                or own['bytes'] != n or off < 0):
            return None
        body = self.pinned(row['source']['path'])[off:off+n]
        if len(body) != n or digest(body) != unlinked:
            return None
        result = compare(body, target, own['relocations'])
        if result['relocation_qualified'] and result['raw_equal'] == own['raw_equal']:
            return own, body, target

    def same(self, name, doc, r, own, body, target):
        if not name.endswith('/records.json') or 'model' not in r:
            return False
        model = doc['models'][r['model']]
        fields = [dict(offset=f['offset'], kind=f['kind'], addend=f['addend'], width=4)
                  for f in model['fields']]
        return (r['sha256'] == digest(target) and bytes.fromhex(model['body']) == body
                and fields == own['relocations'] and r['outside'] == len(target) - 4 * len(fields)
                and r['raw_equal'] == sum(x == y for x, y in zip(body, target)))
