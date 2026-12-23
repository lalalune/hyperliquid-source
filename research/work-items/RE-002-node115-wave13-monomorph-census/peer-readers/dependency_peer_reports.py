"""RE-002 #3929. Verify alternate reports of three registered #115 dependency cohorts."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from byte_progress import compare
from elf_index import sections
from rmp_reader_evidence import ReaderEvidence, REPORTS, TARGET, digest

WAVE13 = 'node115-w13-mono-'
WAVE19 = 'node115-unmined-w19-'
ZFORKS = 'node115-zforks-w3-'
OVERRIDE = 'RE-002-node115-deps-wave-override/comparison.json'
OLD = 'RE-002-i3929-vendor-wave3-peer-relocations/comparison.json'
CURRENT = 'RE-002-i3929-tokio-rayon-peer-relocations/comparison.json'
DECODER = 'RE-010-alt-action-deserializers/comparison.json'
FOLDED = 'research/work-items/RE-002-node115-indexmap-wave13-folded-link/linked-comparison.json'
PEERS = {
    WAVE13: {OVERRIDE: '9b2a1f1f7854a4ce7fbc50e074ac57fdf273014c80fdf11af63c56bab731d21f',
             OLD: '84dca32ed6fc1d3a8e4de45fcbcd9f1eaeed2547694498b20f7800a809182314',
             DECODER: REPORTS[DECODER]},
    WAVE19: {CURRENT: 'cb70e277ba43015a0e3be368c8de6bf8efdacba1aa313cbade836b78c833ec9a'},
    ZFORKS: {name: REPORTS[name] for name in (
        'RE-002-node115-elf-rmp-action-readers/records.json',
        'RE-002-node115-elf-rmp-message-readers/records.json',
        'RE-002-node115-elf-rmp-struct-readers/records.json')},
}


class PeerReports(ReaderEvidence):
    def __init__(self, root, packet, registry, prefix):
        super().__init__(root, packet, registry, prefix)
        self.prefix = prefix

    def originals(self):
        if self.prefix != ZFORKS:
            return super().originals()
        self.image = (self.root / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.image) != TARGET:
            raise ValueError('wrong target')
        self.areas = {s['name']: s for s in sections(self.image)}
        rows = self.record(dict(path=self.base + 'records.json', pointer=['records']))
        self.mine = {(w['start'], w['end']): (i, w) for i, w in enumerate(rows)}

    def owner(self, key):
        if self.prefix != ZFORKS:
            return super().owner(key)
        # Zforks has no id in the original record. Recover it from the
        # dependency and start, then check both original and partial slices.
        i, own = self.mine[key]
        start, end = key
        n = end - start
        target = self.read('.text', start, n)
        live = self.active[key]
        prior = live['prior_candidate']
        ident = self.prefix + own['dependency'] + '-' + format(start, 'x')
        identity = dict(id=ident, start=start, end=end, component='foundation',
                        target='node115', target_body_sha256=digest(target))
        if any(live[k] != v or prior[k] != v for k, v in identity.items()):
            return None
        path = self.base + 'records.json'
        off = own['source_offset']
        if (own['size'] != n or own['target_body_sha256'] != digest(target)
                or prior['evidence'] != path or off < 0
                or prior['relocations'] != dict(path=path, pointer=['records', i, 'relocations'])
                or prior['source'] != dict(path=self.base + 'bodies.bin', encoding='binary',
                                           offset=off, body_sha256=own['source_body_sha256'])):
            return None
        body = self.pinned(prior['source']['path'])[off:off+n]
        if (digest(body) != own['source_body_sha256']
                or not compare(body, target, own['relocations'])['relocation_qualified']
                or not self.placement(live, own, target)):
            return None
        return own, body, target

    def placement(self, live, own, target):
        path = live['evidence']
        link = live['relocations']
        if not link or link['path'] != path:
            return False
        pointer = link['pointer']
        if len(pointer) != 3 or pointer[0] != 'records' or pointer[-1] != 'relocations':
            return False
        row = self.record(dict(path=path, pointer=pointer[:2]))
        if live['source'] != dict(path=str(Path(path).with_name('placed.bin')), encoding='binary',
                                  offset=row['source_offset'], length=len(target),
                                  body_sha256=row['source_body_sha256']):
            return False
        return self.partial(path, row, live, own, target)

    def partial(self, path, row, live, own, target):
        if (any(row[k] != live[k] for k in ('start', 'end', 'id', 'target_body_sha256'))
                or row['unlinked_sha256'] != own['source_body_sha256']):
            return False
        off = row['source_offset']
        doc = self.record(dict(path=path, pointer=[]))
        pack = str(Path(path).with_name('placed.bin'))
        census = self.base + ('records.json' if self.prefix == ZFORKS else 'census.json')
        if (doc['target_sha256'] != TARGET or doc['placed_sha256'] != self.pins[pack]
                or any(doc['sources'][p] != self.pins[p] for p in (census, self.base + 'bodies.bin'))):
            return False
        placed = self.pinned(pack)[off:off+len(target)]
        if off < 0 or digest(placed) != row['source_body_sha256'] or row['sha256'] != digest(placed):
            return False
        result = compare(placed, target, row['relocations'])
        return (result['relocation_qualified'] and result['raw_equal_bytes'] == row['raw_equal_bytes']
                and result['raw_difference_offsets'] == row['raw_difference_offsets'])

    def same_row(self, name, doc, index, live, own, body, target):
        r = doc['records'][index]
        path = 'research/work-items/' + name
        if name == CURRENT:
            return (live['evidence'] == path
                    and self.record(dict(path=path, pointer=['records', index])) == r
                    and live['relocations'] == dict(path=path, pointer=['records', index, 'relocations'])
                    and self.placement(live, own, target))
        if name == OLD:
            # Folded IndexMap links retain the original compiler input,
            # not the older vendor placement, as their prior candidate.
            if live['evidence'] != FOLDED or live['relocations'] is not None:
                return False
            linked = self.direct[FOLDED][live['id']]
            return (live['source']['path'] == str(Path(FOLDED).with_name('linked-code.bin'))
                    and linked['census_id'] == own['id']
                    and linked['unlinked_sha256'] == digest(body) and linked['symbol'] == own['source_symbol']
                    and linked['linked_sha256'] == digest(target) and self.partial(path, r, live, own, target))
        if name == OVERRIDE:
            raw = (self.root / path).with_name('compiler.json').read_bytes()
            if digest(raw) != '94b04a48d799c8c34a523e202765f74cabe34fc3df9af5765bbc5ebd11e4fc55':
                return False
            src = json.loads(raw)['241']
            return (r['key'] == '241' and r['source_offset'] is None and r['binding'] is None
                    and r['source_body_sha256'] == r['target_body_sha256'] == digest(body)
                    and src['relocations'] == own['relocations'] == []
                    and bytes.fromhex(src['body']) == body == target
                    and r['before'] == r['after'] == compare(body, target, []))
        if name == DECODER:
            return (('prior_candidate' not in live or self.placement(live, own, target))
                    and own['source_symbol'].startswith(doc['sources'][r['source']]['symbol'])
                    and self.same(name, doc, r, own, body, target))
        model = doc['models'][r['model']]
        fields = [dict(offset=f['offset'], width=4, kind=f['kind'], addend=f['addend'])
                  for f in model['fields']]
        return (r['own'] is False and r['sha256'] == digest(target)
                and bytes.fromhex(model['body']) == body and fields == own['relocations']
                and r['raw_equal'] == sum(x == y for x, y in zip(body, target))
                and r['outside'] == len(body) - 4 * len(fields))

    def repeats(self, path, raw, doc):
        name = path.parent.name + '/' + path.name
        ref = 'research/work-items/' + name
        # A listed report without a digest is authenticated by the registry's current pin.
        pin = PEERS[self.prefix][name] or self.pins.get(ref) if name in PEERS[self.prefix] else None
        if (not pin or path != self.root / ref or self.pins.get(ref) != pin
                or digest(raw) != pin or doc['target_sha256'] != TARGET):
            return set()
        result = set()
        for index, r in enumerate(doc['records']):
            key = r['start'], r['end']
            if key not in self.active:
                continue
            try:
                if self.mine is None:
                    self.originals()
                match = self.owner(key)
                if match and self.same_row(name, doc, index, self.active[key], *match):
                    result.add(index)
            except (ValueError, KeyError, OSError, IndexError, TypeError):
                continue
        return result
