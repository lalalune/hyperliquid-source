"""Consolidate the twelve verified Wave-20 node #115 census packets into research/byte-windows.json.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Packets are merged in a fixed priority order (earlier wins). A packet window is
skipped when its id is already registered or its [start, end) interval overlaps
any baseline (pre-Wave-20) registry window or any window already accepted from
an earlier packet in this order. Skips are recorded in records.json with the
blocking window id and whether the extents are identical or partially overlap.
Packet windows.json and bodies.bin files stay unchanged. The initial merge
retains the original rows. Later allocation and drop placements preserve the
source and relocation pointers in prior_candidate.

The baseline is every registry window whose id does not carry a Wave-20 packet
prefix, so the computation is reproducible both before and after registration.

Usage (repository root):
  Plan + write records.json:     python3 .../consolidate.py
  Also rewrite the registry:     python3 .../consolidate.py --apply
  Verify registry + records:     python3 .../consolidate.py --verify
"""
import bisect
import hashlib
import json
import runpy
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress

HERE = Path(__file__).resolve().parent
REGISTRY = ROOT / 'research/byte-windows.json'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
W20_PREFIX = 'node115-w20-'

# Priority order (earlier wins on overlap).
PACKETS = [
    ('rmp-serde-a', 'research/work-items/RE-005-node115-wave20-rmp-serde-a-census'),
    ('rmp-serde-c', 'research/work-items/RE-005-node115-wave20-rmp-serde-c-census'),
    ('serde-json-a', 'research/work-items/RE-005-node115-wave20-serde-json-a-census'),
    ('vendored-deps', 'research/work-items/RE-002-node115-wave20-vendored-deps-census'),
    ('fp-l1', 'research/work-items/RE-004-node115-wave20-fp-l1-census'),
    ('fp-base-node-forks', 'research/work-items/RE-012-node115-wave20-fp-base-node-forks-census'),
    ('unattributed-a', 'research/work-items/RE-001-node115-wave20-unattributed-a-census'),
    ('unattributed-b', 'research/work-items/RE-001-node115-wave20-unattributed-b-census'),
    ('serde-core', 'research/work-items/RE-005-node115-wave20-serde-core-census'),
    ('rmp-serde-b', 'research/work-items/RE-005-node115-wave20-rmp-serde-b-census'),
    ('serde-json-b', 'research/work-items/RE-005-node115-wave20-serde-json-b-census'),
    ('sysroot-mono', 'research/work-items/RE-002-node115-wave20-sysroot-mono-census'),
]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Occupancy:
    """Sorted disjoint interval set with owner ids."""

    def __init__(self):
        self.starts, self.items = [], []

    def find(self, s, e):
        i = bisect.bisect_right(self.starts, s)
        hits = []
        if i > 0 and self.items[i - 1][1] > s:
            hits.append(self.items[i - 1])
        while i < len(self.items) and self.items[i][0] < e:
            hits.append(self.items[i])
            i += 1
        return hits

    def add(self, s, e, wid):
        i = bisect.bisect_left(self.starts, s)
        self.starts.insert(i, s)
        self.items.insert(i, (s, e, wid))


def plan(registry):
    baseline = [w for w in registry['windows'] if not w['id'].startswith(W20_PREFIX)]
    occ = Occupancy()
    for w in sorted(baseline, key=lambda w: w['start']):
        if w['target'] == 'node115':
            occ.add(w['start'], w['end'], w['id'])
    baseline_ids = {w['id'] for w in baseline}
    w20_owner = {}
    merged, skipped, per_packet, evidence = [], [], [], {}
    for bucket, rel in PACKETS:
        doc = json.loads((ROOT / rel / 'windows.json').read_text())
        stats = {'bucket': bucket, 'packet': rel, 'windows': 0, 'bytes': 0,
                 'merged_windows': 0, 'merged_bytes': 0, 'skipped_windows': 0, 'skipped_bytes': 0}
        for w in doc['windows']:
            s, e, size = w['start'], w['end'], w['end'] - w['start']
            stats['windows'] += 1
            stats['bytes'] += size
            reason = None
            if w['target'] != 'node115':
                reason = {'reason': 'foreign-target'}
            elif w['id'] in baseline_ids or w['id'] in w20_owner:
                reason = {'reason': 'duplicate-id'}
            else:
                hits = occ.find(s, e)
                if hits:
                    hs, he, hid = hits[0]
                    kind = 'identical-extent' if (hs, he) == (s, e) else 'partial-overlap'
                    where = w20_owner.get(hid, 'pre-wave20-registry')
                    reason = {'reason': f'{kind}', 'blocking_window': hid, 'blocking_source': where,
                              'blocking_extent': [hs, he], 'blocking_count': len(hits)}
            if reason:
                stats['skipped_windows'] += 1
                stats['skipped_bytes'] += size
                skipped.append({'id': w['id'], 'bucket': bucket, 'start': s, 'end': e, **reason})
                continue
            occ.add(s, e, w['id'])
            w20_owner[w['id']] = bucket
            merged.append(w)
            stats['merged_windows'] += 1
            stats['merged_bytes'] += size
            for path in {w['evidence'], w['source']['path']} | (
                    {w['relocations']['path']} if w.get('relocations') else set()):
                evidence[path] = sha((ROOT / path).read_bytes())
        per_packet.append(stats)
    return baseline, merged, skipped, per_packet, evidence


def records_doc(merged, skipped, per_packet, evidence):
    return {
        'schema_version': 1,
        'work_item': 'RE-001-node115-wave20-consolidation',
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA256},
        'priority_order': [b for b, _ in PACKETS],
        'rule': 'Earlier packet wins; skip any window whose id is registered or whose interval '
                'overlaps a pre-Wave-20 registry window or an already-merged Wave-20 window.',
        'per_packet': per_packet,
        'totals': {'merged_windows': len(merged), 'merged_bytes': sum(w['end'] - w['start'] for w in merged),
                   'skipped_windows': len(skipped), 'skipped_bytes': sum(r['end'] - r['start'] for r in skipped)},
        'merged_ids_sha256': sha('\n'.join(w['id'] for w in merged).encode()),
        'evidence_sha256': dict(sorted(evidence.items())),
        'skipped': skipped,
    }


def serialize(registry):
    return json.dumps(registry, separators=(',', ':')) + '\n'


SERDE_PEERS = 'research/work-items/RE-002-node115-deps-wave-serde/'
SERDE_3929 = 'research/work-items/RE-002-i3929-wave20-serde-peer-relocations/'


def check_retained(placed, pending, prior_hash):
    """Reopen just the prior unresolved i32 fields, preserving every resolved byte."""
    prior = bytearray(placed)
    for field in pending:
        offset = field['offset']
        if not (field['width'] == 4 and 0 <= offset <= len(placed)-4):
            raise AssertionError()
        prior[offset:offset+4] = bytes(4)
    if not (sha(prior) == prior_hash):
        raise AssertionError('earlier peer operand changed')


def serde_references(merged, evidence):
    """Replay the exact peer choices retained in upstream 6a3d52584b."""
    rows = [dict(w) for w in merged]
    place_references(rows, evidence, 'RE-002-node115-deps-wave-serde',
                     'Rust Serde and sysroot peer references',
                     'Complete .text FDE. Disjoint compiler matches predict PC32, PLT32 and GOTPCREL fields.',
                     (1995, 772615, 27),
                     ('128e7b3eb98ae2f9c8cebcafff714e5542fde011abe07e5c99ca625d143a0da8',
                      'be4e016186df1596093a3c2385c4c9cdc8ded7b835d598e90cdf147f8fe5a896',
                      '2a31f80213af61d7aaa6241248e43e69da48c4cf1f1f5674717817331a4f02c5'))
    by_id = {w['id']: w for w in rows}
    reports = {SERDE_PEERS + 'comparison.json': json.loads((ROOT / SERDE_PEERS / 'comparison.json').read_bytes())}
    report, source = SERDE_3929 + 'comparison.json', SERDE_3929 + 'placed.bin'
    raw, data = (ROOT / report).read_bytes(), (ROOT / source).read_bytes()
    if not (sha(raw) == '58bf87eec56a0c02f00e64bff2c747badb4933f5b4bf1ac26806f5db371e7b3b'):
        raise AssertionError()
    if not (sha(data) == '68d6ae2a7c686e6bea2fd8172409d6f11bf2d0b129c58ef6bc810fbc076eb536'):
        raise AssertionError()
    evidence.update({report: sha(raw), source: sha(data)})
    reports[report] = json.loads(raw)
    # The two packets share many proposals. Only these 23 #3929 records
    # were active in upstream, including eight refinements of earlier peers.
    for i in (283, 287, 289, 294, 329, 345, 593, 717, 1110, 1167, 1236, 1239,
              1245, 1305, 1415, 1416, 1418, 1419, 1441, 1481, 1490, 1755, 1818):
        r = reports[report]['records'][i]
        w = by_id[r['id']]
        if not (all(w[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))):
            raise AssertionError()
        n, off = r['end']-r['start'], r['source_offset']
        body = data[off:off+n]
        if not (sha(body) == r['source_body_sha256']):
            raise AssertionError()
        if not ((r['source_body_sha256'] == w['target_body_sha256']) == (not r['relocations'])):
            raise AssertionError()
        if w['evidence'] in reports:
            index, = w['prior_candidate']['pointer']
            prior = reports[w['evidence']]['records'][index]
            if not (prior['id'] == r['id'] and prior['unlinked_sha256'] == r['unlinked_sha256']):
                raise AssertionError()
            check_retained(body, prior['relocations'], prior['source_body_sha256'])
        else:
            if not (w['source']['body_sha256'] == r['unlinked_sha256']):
                raise AssertionError()
            w['prior_candidate'] = {k: w[k] for k in ('evidence', 'source', 'relocations')}
        w.update(source=dict(path=source, encoding='binary', offset=off, length=n,
                             body_sha256=r['source_body_sha256']), evidence=report)
        if r['relocations']:
            w['relocations'] = dict(path=report, pointer=['records', i, 'relocations'])
        else:
            w.pop('relocations')
    return {w['id']: w for w in rows if w['evidence'] in reports}, reports


def foundation_references(merged, evidence):
    """Retain the six Wave-20 partial placements from #3906."""
    path = 'research/work-items/RE-001-i3906-foundation-relocations/'
    report, previous, source = (path + f for f in ('comparison.json', 'inputs.json', 'placed.bin'))
    for rel, expected in ((report, 'a02647b72221f0d9e2d8706d7b1e96d70959795df9f6c75e047fd94603810703'),
                          (previous, 'c4dafd278dcb616dd085410ad210b602fad106532f4a0316c65d08a4df600053'),
                          (source, '757b66e7db6ca60959a2d3e440d7ed4a886f1023bf1c115f9131070df05991ee')):
        if not (sha((ROOT / rel).read_bytes()) == expected):
            raise AssertionError()
        evidence[rel] = expected
    originals = json.loads((ROOT / previous).read_bytes())['eligible_windows']
    placed = (ROOT / source).read_bytes()
    by_id = {w['id']: w for w in merged}
    seen = 0
    for i, r in enumerate(json.loads((ROOT / report).read_bytes())['records']):
        if not r['id'].startswith(W20_PREFIX):
            continue
        w = by_id[r['id']]
        if not (w == originals[i] and w['component'] == 'foundation' and 'dependency' not in w):
            raise AssertionError()
        if not (all(w[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))):
            raise AssertionError()
        if not (w['source']['body_sha256'] == r['prior_body_sha256']):
            raise AssertionError()
        off, n = r['placed_offset'], w['end']-w['start']
        body = placed[off:off+n]
        if not (sha(body) == r['source_body_sha256'] != w['target_body_sha256'] and r['relocations']):
            raise AssertionError()
        check_retained(body, [dict(offset=f['offset'], width=4) for f in r['placed']], w['source']['body_sha256'])
        w.update(source=dict(path=source, encoding='binary', offset=off, length=n, body_sha256=sha(body)),
                 evidence=report, prior_candidate=dict(path=previous, pointer=['eligible_windows', i]),
                 relocations=dict(path=report, pointer=['records', i, 'relocations']),
                 boundary_basis=w['boundary_basis'] +
                 f". {len(r['placed'])} operands predicted before comparison, {len(r['relocations'])} open.")
        seen += 1
    if not (seen == 6):
        raise AssertionError()


def asset_references(merged, evidence):
    """Keep the three #3908 unwind calls when replaying Wave 20."""
    prefix = 'research/work-items/RE-004-i3908-assets-relocations/'
    report, source = prefix + 'comparison.json', prefix + 'placed.bin'
    data, placed = (ROOT / report).read_bytes(), (ROOT / source).read_bytes()
    if not (sha(data) == '91c96f79648db8f4320df29054eb1c7045b4493e6538299ac84d7dbd0278061b'):
        raise AssertionError()
    if not (sha(placed) == '705d3a6792306740469913a40eaddfb6358a3c96c759a68ad973fb0dad3611f4'):
        raise AssertionError()
    evidence.update({report: sha(data), source: sha(placed)})
    doc = json.loads(data)
    if not (doc['target']['sha256'] == TARGET_SHA256):
        raise AssertionError()
    by_id = {w['id']: w for w in merged}
    seen = set()
    for i, r in enumerate(doc['records']):
        if not r['id'].startswith(W20_PREFIX):
            continue
        w = by_id[r['id']]
        if not (w['component'] == 'assets' and 'dependency' not in w):
            raise AssertionError()
        if not (all(w[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))):
            raise AssertionError()
        if not (w['source']['body_sha256'] == r['prior_source_body_sha256']):
            raise AssertionError()
        off, n = r['source_offset'], w['end'] - w['start']
        body = placed[off:off+n]
        if not (n == 270 and sha(body) == r['source_body_sha256']):
            raise AssertionError()
        call, = r['placed_relocations']
        if not ((call['offset'], call['kind'], call['addend'], call['destination_va']) == (266, 4, -4, 0x63f0a50)):
            raise AssertionError()
        if not (w['end'] + int.from_bytes(body[266:], 'little', signed=True) == call['destination_va']):
            raise AssertionError()
        check_retained(body, [dict(offset=266, width=4)], w['source']['body_sha256'])
        w.update(source=dict(path=source, encoding='binary', offset=off, length=n, body_sha256=sha(body)),
                 evidence=report, prior_candidate=w.copy(),
                 relocations=dict(path=report, pointer=['records', i, 'relocations']))
        seen.add(r['start'])
    if not (seen == {0x2c579f0, 0x55ccf60, 0x55cd070}):
        raise AssertionError()


def apply_placements(merged, evidence):
    peers, reports = serde_references(merged, evidence)
    originals = {w['id']: dict(w) for w in merged if w['id'] in peers}
    apply_linked(merged, evidence)
    foundation_references(merged, evidence)
    asset_references(merged, evidence)
    archives = {}
    for i, w in enumerate(merged):
        uid = w['id']
        if uid not in peers:
            continue
        peer = peers[uid]
        if w == originals[uid] or not peer.get('relocations'):
            # Preserve existing exact selections even when a second
            # compiler reconstruction independently reaches the same body.
            if w != originals[uid]:
                if not (w['source']['body_sha256'] == peer['source']['body_sha256'] == w['target_body_sha256']):
                    raise AssertionError()
            merged[i] = peer
            continue
        src = w['source']
        if not (w['relocations'] is None and src['body_sha256'] == peer['target_body_sha256']):
            raise AssertionError()
        path, off = src['path'], src['offset']
        if path not in archives:
            archives[path] = (ROOT / path).read_bytes()
            if not (sha(archives[path]) == evidence[path]):
                raise AssertionError()
        placed = archives[path][off:off+src['length']]
        if not (sha(placed) == src['body_sha256']):
            raise AssertionError()
        r = reports[peer['evidence']]['records'][peer['relocations']['pointer'][1]]
        if not (r['id'] == uid and r['unlinked_sha256'] == originals[uid]['source']['body_sha256']):
            raise AssertionError()
        check_retained(placed, r['relocations'], peer['source']['body_sha256'])
        w['prior_candidate'] = peer


def apply_linked(merged, evidence):
    """Reproduce source placements after the original priority merge."""
    for name, count, size in (('alloc-drop', 1356, 271954), ('alloc-panic', 415, 70236),
                              ('num-fmt', 137, 50066), ('mono', 509, 360139),
                              ('deque', 33, 3812), ('enum', 80, 12736),
                              ('location-order', 12, 53569), ('rmp-encode', 33, 35228),
                              ('rmp-serializer', 34, 19778), ('tokio-runtime', 3, 6659),
                              ('vec-cleanup', 209, 18478), ('drop-loop', 144, 25756),
                              ('deque-cleanup', 27, 2508), ('rmp-shared', 5, 6725),
                              ('enum-pair', 35, 3796), ('l1map-entries', 6, 2836),
                              ('iterator-owner', 150, 26577), ('tokio-worker', 3, 11156),
                              ('rmp-visitor-peer', 52, 71391), ('rmp-visitor-runs', 19, 11192),
                              ('clone-growth', 5, 606), ('tokio-timer', 1, 8291),
                              ('sysroot-shared-bindings', 4, 24129),
                              ('demangle-layout', 2, 6826), ('nested-drops', 45, 106252),
                              ('drop-layouts', 53, 53000),
                              ('rayon', 5, 31422), ('l1map-recursion-users', 1, 5973),
                              ('l1map-queue-users', 19, 4917), ('l1map-queue-aliases', 8, 2031),
                              ('indexmap-drop', 149, 26874), ('indexmap-cleanup', 48, 37806),
                              ('indexmap-drop-family', 56, 15343), ('indexmap-stride', 43, 9071),
                              ('indexmap-parent', 8, 1823), ('clap-core-dispatch', 7, 24388),
                              ('indexmap-secondary', 3, 615), ('clap-drop-runs', 12, 14290),
                              ('hashbrown-reserve', 26, 50890), ('hashbrown-raw', 21, 5171),
                              ('clap-vendor-dispatch', 1, 15815),
                              ('indexmap-version', 8, 2241), ('indexmap-key', 15, 3110),
                              ('clap-error-methods', 1, 6706), ('indexmap-nested', 3, 567),
                              ('indexmap-wave4', 1, 1909), ('indexmap-swap', 8, 5611),
                              ('indexmap-unique', 4, 4248), ('indexmap-insert', 6, 6178),
                              ('serde-json-callers', 36, 16327), ('serde-json-zmij', 8, 3602),
                              ('sysinfo-threadpool', 1, 27481), ('tokio-harness', 1, 5289),
                              ('tokio-abort', 51, 2958),
                              ('indexmap-insert-cleanup', 6, 7362), ('indexmap-insert-twins', 5, 5348),
                              ('indexmap-unique-payload', 4, 4432),
                              ('indexmap-unique-return', 3, 2865),
                              ('indexmap-vector-alias', 3, 3112),
                              ('indexmap-recursive', 5, 1310),
                              ('indexmap-sibling', 2, 2052),
                              ('indexmap-hash-calls', 1, 1823), ('tokio-scheduler', 4, 40846),
                              ('btree-strides', 3, 92873),
                              ('btree-splits', 2, 42077),
                              ('btree-tracking-layouts', 3, 48947)):
        place_packet(merged, evidence, name, count, size)
    place_references(merged, evidence, 'RE-002-node115-collections-peer-relocations',
                     'Rust 1.95.0 core and alloc references',
                     'Complete .text FDE. Disjoint Rust compiler matches predict the placed references.',
                     (1245, 299808, 382),
                     ('6d9ade9d378fb4931366fb9277ce05154a7aed10bb938474cd2c68cfa0baf626',
                      '37a0e04628acaca5f393868161247ef64567569c6c770217932ed1c4f998453b',
                      '69e5f4e0dd353b431347154f9c854c753c94b1e9e3584a5c4e167eb1efb369b2'))
    place_references(merged, evidence, 'RE-001-node115-l1map-dispatch-references',
                     'Rust 1.95.0 L1Map entry references',
                     'Complete .text FDE. Separate entry paths bind diagnostics and local helper candidates.',
                     (45, 16688, 0),
                     ('853c44fb3d9de783cd8fc16f288805f12b9ee5514032aec975744578303f3d46',
                      'a98783457cb53dd89cb1a3847e969d1451fe7430105181bb00bc4e5ab7f6e9d1',
                      '0619d12f145c7c545bb09079084265b62c07fa1f76931ad89d54a2b337359ffb'))
    place_packet(merged, evidence, 'sysroot-generics', 179, 117261)
    place_packet(merged, evidence, 'sysroot-deque', 233, 90124)
    place_packet(merged, evidence, 'sysroot-drift', 137, 36048)
    place_packet(merged, evidence, 'sysroot-enums', 174, 45241)
    place_packet(merged, evidence, 'sysroot-glue', 304, 37997)
    place_packet(merged, evidence, 'sysroot-format', 21, 6792)
    place_packet(merged, evidence, 'sysroot-maps', 28, 12221)
    place_packet(merged, evidence, 'sysroot-owned', 112, 31507)
    place_packet(merged, evidence, 'sysroot-teardown', 80, 19032)
    place_packet(merged, evidence, 'sysroot-neighbors', 54, 12962)
    place_packet(merged, evidence, 'sysroot-descriptors', 4, 1591)
    place_packet(merged, evidence, 'sysroot-transport', 24, 6417)
    place_packet(merged, evidence, 'tokio-peer', 53, 17495)
    place_packet(merged, evidence, 'tokio-cell', 25, 20701)
    place_packet(merged, evidence, 'tokio-runtime-cores', 12, 2048)
    place_packet(merged, evidence, 'tokio-connect-drops', 11, 2818)
    place_packet(merged, evidence, 'json-content', 2, 2478)
    place_packet(merged, evidence, 'tokio-output', 7, 15529)
    place_packet(merged, evidence, 'json-variant-ends', 17, 7031)
    place_packet(merged, evidence, 'json-parser-terminators', 2, 6126)
    place_packet(merged, evidence, 'tokio-binding', 4, 7547)
    place_packet(merged, evidence, 'tokio-owned', 10, 8574)
    place_packet(merged, evidence, 'tokio-paired-tasks', 6, 6068)
    place_packet(merged, evidence, 'tokio-channel-cleanup', 4, 1891)
    place_packet(merged, evidence, 'tokio-channel-guards', 5, 759)
    place_packet(merged, evidence, 'json-position-errors', 1, 595)
    place_packet(merged, evidence, 'json-container-lookahead', 2, 3948)
    place_packet(merged, evidence, 'json-primitive-visitors', 5, 1884)
    place_packet(merged, evidence, 'json-string-visitors', 1, 1408)
    place_packet(merged, evidence, 'json-access-visitors', 214, 33009)
    place_packet(merged, evidence, 'json-option-visitors', 18, 6291)
    place_packet(merged, evidence, 'json-map-entry-payloads', 184, 62734)
    place_packet(merged, evidence, 'json-map-entry-specializations', 110, 70200)
    place_packet(merged, evidence, 'json-map-entry-integers', 34, 13279)
    place_packet(merged, evidence, 'json-struct-fields', 199, 40096)
    place_packet(merged, evidence, 'json-field-adapters', 330, 18150)
    place_packet(merged, evidence, 'json-adjacent-fields', 52, 2860)
    place_packet(merged, evidence, 'json-variant-fields', 65, 6215)
    place_packet(merged, evidence, 'json-map-access-writers', 24, 7980)
    place_packet(merged, evidence, 'json-reader-payloads', 11, 3063)
    place_packet(merged, evidence, 'json-sequence-tuples', 26, 14969)


def place_references(merged, evidence, name, kind, basis, expected, digests):
    """Replay the Wave-20 subset, including references still open after placement."""
    packet = f'research/work-items/{name}/'
    report, previous, source = (packet + file for file in ('comparison.json', 'previous.json', 'placed.bin'))
    for path, digest in zip((report, previous, source), digests, strict=True):
        if not (sha((ROOT / path).read_bytes()) == digest):
            raise AssertionError()
        evidence[path] = digest
    by_id = {w['id']: w for w in merged}
    prior = json.loads((ROOT / previous).read_bytes())
    code = (ROOT / source).read_bytes()
    count = size = full = 0
    for i, r in enumerate(json.loads((ROOT / report).read_bytes())['records']):
        if not r['id'].startswith(W20_PREFIX):
            continue
        row = by_id[r['id']]
        if not (row == prior[i] and r['prior_index'] == i):
            raise AssertionError()
        if not (all(row[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))):
            raise AssertionError()
        if not (row['source']['body_sha256'] == r['unlinked_sha256']):
            raise AssertionError()
        off, n = r['source_offset'], r['end'] - r['start']
        if not (sha(code[off:off+n]) == r['source_body_sha256']):
            raise AssertionError()
        if not ((r['source_body_sha256'] == row['target_body_sha256']) == (not r['relocations'])):
            raise AssertionError()
        row.update(source=dict(path=source, encoding='binary', offset=off, length=n,
                               body_sha256=r['source_body_sha256']),
                   source_kind=kind,
                   boundary_basis=basis,
                   evidence=report, prior_candidate=dict(path=previous, pointer=[i]),
                   relocations=dict(path=report, pointer=['records', i, 'relocations']) if r['relocations'] else None)
        count += 1
        size += n
        full += not r['relocations']
    if not ((count, size, full) == expected):
        raise AssertionError()


JSON_PROBES = {
    'json-access-visitors': (
        'Rust JSON access visitors',
        'Independent reader helpers and whole-body payload trials resolve map and sequence access.',
        '9c70a6986964811fe8f63f5535848ff4fc52a66db3e4151cecdf8cb11491f07a',
        '4c2935d9606c642ea89082c48a30876e130aa7d5aa12bcc072bd1cb949189d15'),
    'json-option-visitors': (
        'Rust JSON option visitors',
        'Separate reader paths and whole-body trials constrain option error and payload calls.',
        'e0baec48527f7427be8bfe45c73f42062c043354d40f91fd2daf791eeb9a0dd4',
        '11faebf8cf727f5c043c388dbbb7202d20a7866dca02ee1ed6ac377c91be3daa'),
    'json-map-entry-payloads': (
        'Rust JSON map entry payloads',
        'Linked string and key writers constrain reserve families for whole-body payload trials.',
        '61ee75b73a6b954c1fdf79ead4a0e90053a96cdb114a6ef013cb868608c1bec6',
        '7cad850f6ca83a750827eb0393552a998f312541cda8211dfdb14aff35f80a0d'),
    'json-map-entry-specializations': (
        'Rust JSON map entry specializations',
        'Writer references and overflow positions constrain whole-body payload trials.',
        '3ac860c0e404dd218553aa0fdbc0d95260d8e69a9552526b7c3a211170455b14',
        '1813b8973c81e2ef834419e8109166389bb674ad8e91f24678d8a95990db076d'),
    'json-map-entry-integers': (
        'Rust JSON map entry integers',
        'Decimal tables and separate writer methods constrain integer and sequence calls.',
        'e4098a62d293b5e9f28b53f3edd5ecb1b1b4e3f4363d020ef13414b9698b59d6',
        '0d1a9e3f7f0c71b964b163296a06b95abb5f050fd8d5e88e179a00d212d7500d'),
    'json-struct-fields': (
        'Rust JSON struct fields',
        'Separate key references and writer paths constrain whole-body key and payload trials.',
        'e16421abd02c4b5c427a69dfeaa6321d840a7f48f86b19bf3c13d2cd50c9d953',
        '9f0f5b3fa12f1a0d4f3518183dfeb96340556b1210025484f19f8a5b504b8d4a'),
    'json-field-adapters': (
        'Rust JSON field adapters',
        'Separate key references and matching reserve calls constrain field adapter trials.',
        '32bc4d47dc47d9c1a66c78daf2e5e993c5b7638028ad42fd68294faa8d5cd6f6',
        'a5ed90abcab635cccf0fefab63f6ab325fffe3bcb3efe82321541afe19f61e70'),
    'json-adjacent-fields': (
        'Rust JSON adjacent fields',
        'Caller string positions and compiler widths constrain key and payload trials.',
        'aa973baf6a8906e4ef19bf4ea8dd485693ed30abaf9ca5db7fec54bfccbb1a0a',
        '4c425a20bd1e7d46541abbdb67810c42d47c1367affcffc165555751e4f56f87'),
    'json-variant-fields': (
        'Rust JSON variant fields',
        'Independent variant panic references and writer paths constrain field and payload trials.',
        '68273c94fd342d9c9e66ba066710ca3421ec08c24e2d74057cbc646bfe805e10',
        '877940b6acc45aeacbe496fe6166132f9df14d9dd14bc68a0015f07124782cc3'),
    'json-map-access-writers': (
        'Rust JSON map access writers',
        'Disjoint string and key writers identify reserve methods for whole-body payload trials.',
        '795956aeaff9bc591cc539a8b32c07e0f89775cce5dc306e901dfba1c3cb90e1',
        'b3fd74422a4ecddd6be57561b1eb1d6371266f670ecbb577762c3788bc55af15'),
    'json-reader-payloads': (
        'Rust JSON reader payloads',
        'Disjoint reader paths constrain payload calls while location data retains a line mismatch.',
        'cd03731475d3803a208f669971eb4ab83d0992906eae462f8225c7b6a1f204bd',
        '4ad94a0736ec98743258427560201912cb47019ce4c54bdce9d3074bc56f19fd'),
    'json-sequence-tuples': (
        'Rust JSON sequence and tuple readers',
        'Separate formatter and reader paths constrain candidate vtables, payloads and cleanup calls.',
        'f43a48720452471e331e6f11b10815c0d85f672f4e745f16ed507e02c7fd1162',
        '5a3f5ef92ad9a1211e9559964ed98e1d024698fb27902e3663dab7a5f615d9a5'),
}


def withdrawn_packets():
    doc = json.loads((ROOT / "research/work-items/RE-001-node115-placed-credit-revert/ids.json").read_bytes())
    return set(doc["withdrawn_packets"])


def place_packet(merged, evidence, name, count, expected_bytes):
    packet = f'research/work-items/RE-002-node115-wave20-{name}-link/'
    kind = 'Rust ThinLTO allocation and drop glue'
    basis = 'Independent allocator wrappers, source symbols and named relocation targets.'
    if name == 'num-fmt':
        kind = 'Rust ThinLTO numeric formatting'
        basis = 'Two independent sysroot formatters bind the four digit table addresses.'
    if name == 'mono':
        kind = 'Rust sysroot monomorphizations'
        basis = 'Named symbols or matching independent witnesses resolve the source locations.'
    if name == 'deque':
        kind = 'Rust RawVec and VecDeque'
        basis = 'Separate allocator bindings identify the helper for each caller.'
    if name == 'enum':
        kind = 'Rust enum destructor'
        basis = 'Disjoint callers identify the iterator helper family. Concrete generic identity is unresolved.'
    if name == 'location-order':
        packet = 'research/work-items/RE-002-node115-location-order-link/'
        kind = 'Rust unwrap location placement'
        basis = 'Ordered source location references in disjoint callers predict the data addresses.'
    if name == 'rmp-encode':
        packet = 'research/work-items/RE-002-node115-rmp-encode-link/'
        kind = 'Rust rmp 0.8.14 encoding'
        basis = 'Compiler field roles and separate helper references place the encoder calls.'
    if name == 'rmp-serializer':
        packet = 'research/work-items/RE-002-node115-rmp-serializer-link/'
        kind = 'Rust rmp-serde serializer methods'
        basis = 'Separate MessagePack writer bodies and outside calls place the references.'
    if name == 'vec-cleanup':
        kind = 'Rust Vec drop and cleanup'
        basis = 'Matching argument expressions and deallocator paths in outside callers identify the helper.'
    if name == 'tokio-runtime':
        packet = 'research/work-items/RE-002-node115-tokio-runtime-link/'
        kind = 'Rust Tokio runtime and task support'
        basis = 'Separate source locations, task data, waker entries and TLS witnesses place the references.'
    if name == 'drop-loop':
        kind = 'Rust Vec drop loops'
        basis = 'Disjoint callers agree on element strides and helper destinations.'
    if name == 'tokio-timer':
        packet = 'research/work-items/RE-002-node115-tokio-timer-link/'
        kind = 'Rust Tokio timer and driver helpers'
        basis = 'Separate scheduler references, table layout and field checks bind the destinations.'
    if name == 'sysroot-shared-bindings':
        packet = 'research/work-items/RE-002-node115-sysroot-shared-bindings-link/'
        kind = 'Rust standard library shared references'
        basis = 'Disjoint callers share relocation symbols and fix the helper destinations.'
    if name == 'demangle-layout':
        packet = 'research/work-items/RE-002-node115-demangle-layout-link/'
        kind = 'Rust demangler helpers'
        basis = 'Compiler literal layout, ordered closures and independent references select the destinations.'
    if name == 'clone-growth':
        kind = 'Rust clone and growth helpers'
        basis = 'Separate allocator callers and helper symbols identify growth and cleanup bindings.'
    if name == 'iterator-owner':
        kind = 'Rust enum iterator owners'
        basis = 'Separate callers outside the wrapper set establish iterator and allocation size.'
    if name == 'tokio-worker':
        packet = 'research/work-items/RE-002-node115-tokio-worker-link/'
        kind = 'Rust Tokio workers and task drops'
        basis = 'Separate task references, TLS layout and outside call sites place the fields.'
    if name == 'enum-pair':
        kind = 'Rust enum destructor pairs'
        basis = 'Disjoint callers identify the destructor and deallocation size.'
    if name == 'deque-cleanup':
        kind = 'Rust deque cleanup and comparison'
        basis = 'Separate callers, allocator paths and the named bcmp import select the destinations.'
    if name == 'rmp-visitor-runs':
        packet = 'research/work-items/RE-002-node115-rmp-visitor-runs-link/'
        kind = 'Rust Serde visitor table runs'
        basis = 'Separate references and vtable order predict the five fields.'
    if name == 'rmp-visitor-peer':
        packet = 'research/work-items/RE-002-node115-rmp-visitor-peer-link/'
        kind = 'Rust Serde visitor dispatch'
        basis = 'A separate caller and an excluded sibling identify the five placements.'
    if name == 'rmp-shared':
        packet = 'research/work-items/RE-002-node115-rmp-shared-link/'
        kind = 'Rust rmp-serde shared calls'
        basis = 'Independent outside references and compiled switch tables identify the linked fields.'
    if name == 'l1map-entries':
        packet = 'research/work-items/RE-001-node115-l1map-entries/'
        kind = 'Rust L1Map occupied entry'
        basis = 'Ordered panic records, disjoint calls and nearest matching drop helpers bind the references.'
    if name in ('rayon', 'l1map-recursion-users', 'l1map-queue-users', 'l1map-queue-aliases'):
        packet = f'research/work-items/RE-002-node115-{name}-link/'
    if name == 'rayon':
        kind = 'Rust Rayon worker and runtime helpers'
        basis = 'Outside callers, TLS, named imports and ordered sections resolve the references.'
    if name == 'l1map-recursion-users':
        kind = 'Rust alloc BTreeMap helpers'
        basis = 'Separate dispatch callers and recursive callee bodies constrain the references.'
    if name == 'l1map-queue-users':
        kind = 'Rust alloc VecDeque helpers'
        basis = 'Separate dispatch callers, ordered GOT slots and wrap helpers constrain the references.'
    if name == 'l1map-queue-aliases':
        kind = 'Rust alloc VecDeque users'
        basis = 'Separate dispatch roles and neighboring callers identify the wrap and growth references.'
    if name == 'clap-core-dispatch':
        packet = 'research/work-items/RE-002-node115-clap-core-dispatch-link/'
        kind = 'Rust clap and core dispatch'
        basis = 'Disjoint callers, source locations and adjacent sections constrain the fields.'
    if name == 'clap-drop-runs':
        packet = 'research/work-items/RE-002-node115-clap-drop-runs-link/'
        kind = 'Rust clap drop glue'
        basis = 'Ordered compiler sections and other callers constrain the targets.'
    if name == 'clap-vendor-dispatch':
        packet = 'research/work-items/RE-002-node115-clap-vendor-dispatch-link/'
        kind = 'Rust clap vendor dispatch'
        basis = 'Separate caller references, compiler sections and the linked switch table identify the fields.'
    if name == 'clap-error-methods':
        packet = 'research/work-items/RE-002-node115-clap-error-methods-link/'
        kind = 'Rust clap error methods'
        basis = 'Source sections and independent dispatch slots place error and cleanup calls.'
    hashbrown = name in ('hashbrown-reserve', 'hashbrown-raw')
    indexmap = name in ('indexmap-drop', 'indexmap-cleanup', 'indexmap-drop-family',
                        'indexmap-stride', 'indexmap-parent', 'indexmap-secondary',
                        'indexmap-version', 'indexmap-key', 'indexmap-nested', 'indexmap-wave4', 'indexmap-swap',
                        'indexmap-unique', 'indexmap-insert', 'indexmap-insert-cleanup',
                        'indexmap-insert-twins', 'indexmap-unique-payload', 'indexmap-unique-return',
                        'indexmap-vector-alias', 'indexmap-recursive', 'indexmap-sibling')
    if indexmap:
        packet = f'research/work-items/RE-002-node115-{name}-link/'
        kind = 'Rust IndexMap drop glue'
        basis = 'Separate hashbrown references and allocator calls place the fields.'
        if name == 'indexmap-cleanup':
            kind = 'Rust IndexMap cleanup'
            basis = 'Separate cleanup calls and ordered helper pairs predict the references. Payload types remain open.'
        if name == 'indexmap-drop-family':
            kind = 'Rust IndexMap drop families'
            basis = 'Independent cleanup references constrain the targets. Payload bodies remain open.'
        if name == 'indexmap-stride':
            kind = 'Rust IndexMap layout'
            basis = 'Outside transfers and stride arithmetic constrain cleanup. Payload bodies remain open.'
        if name == 'indexmap-parent':
            kind = 'Rust IndexMap parent references'
            basis = 'Disjoint parents and location pairs constrain cleanup. Payload bodies remain open.'
        if name == 'indexmap-secondary':
            kind = 'Rust IndexMap cleanup calls'
            basis = 'Separate caller and cleanup witnesses identify the targets. Payload bodies remain open.'
        if name == 'indexmap-version':
            kind = 'Rust IndexMap 2.10.0 probe'
            basis = 'Four source locations and disjoint callers constrain the linkage. Prior labels identify the census.'
        if name == 'indexmap-key':
            kind = 'Rust IndexMap 2.10.0 typed key probe'
            basis = 'External hash, lookup and result users select the bindings. Prior labels identify the census.'
        if name == 'indexmap-swap':
            kind = 'Rust IndexMap 2.10.0 swap removal'
            basis = 'Two disjoint insert_full callers per layout constrain stack cleanup. Payload code remains open.'
        if name == 'indexmap-insert-cleanup':
            kind = 'Rust IndexMap 2.10.0 insertion cleanup'
            basis = 'Outside rehash and cleanup calls distinguish the stack and pointer transfers.'
        if name == 'indexmap-unique-payload':
            kind = 'Rust IndexMap unique payloads'
            basis = 'Disjoint resize calls and payload cleanup sites fix both slot pairs and destructors.'
        if name == 'indexmap-unique-return':
            kind = 'Rust IndexMap return layouts'
            basis = 'Separate consumer transfers and compiler result layouts determine the resize pair.'
        if name == 'indexmap-vector-alias':
            kind = 'Rust IndexMap vector aliases'
            basis = 'Disjoint vector calls and two independent alias groups constrain resize and cleanup.'
        if name == 'indexmap-recursive':
            kind = 'Rust IndexMap recursive drops'
            basis = 'Separate recursive caller chains distinguish nested cleanup targets.'
        if name == 'indexmap-sibling':
            kind = 'Rust IndexMap insertion siblings'
            basis = 'Two disjoint caller groups independently predict the grow and rehash pair.'
        if name == 'indexmap-insert-twins':
            kind = 'Rust IndexMap 2.10.0 insertion layouts'
            basis = 'Disjoint common landmarks and consumer strides constrain the cleanup twins.'
        if name == 'indexmap-unique':
            kind = 'Rust IndexMap 2.10.0 unique insertion'
            basis = 'Outside reserve and cleanup callers distinguish growth and drop targets.'
        if name == 'indexmap-insert':
            kind = 'Rust IndexMap 2.10.0 full insertion'
            basis = 'Separate reserve witnesses and matching layouts constrain the slot pairs.'
        if name == 'indexmap-nested':
            kind = 'Rust IndexMap 2.10.0 nested lookup'
            basis = 'Outside consumers constrain nested and wide bucket layouts. Prior labels identify the census.'
        if name == 'indexmap-wave4':
            kind = 'Rust IndexMap 2.10.0 and hashbrown 0.15.2'
            basis = 'Three adjacent maps and separate users constrain hash and lookup calls. Prior labels identify the census.'
    if hashbrown:
        packet = f'research/work-items/RE-002-node115-{name}-link/'
        if name == 'hashbrown-reserve':
            kind = 'Rust hashbrown reserve'
            basis = 'Separate panic sites and ordered descriptors constrain cleanup and reserve calls.'
        else:
            kind = 'Rust hashbrown lookup and cleanup'
            basis = 'Disjoint caller and descriptor references constrain lookup and cleanup.'
    sysroot = {
        'sysroot-generics': ('Rust 1.95.0 Wave 20 sysroot generics', 'sysroot-mono',
            '468eb627b5cdd9e180b15218d20259e1e4259a7069af499bda26a8612498a36a',
            'acc63a9ef006de099fc624e343cbd3d62fb82e429b9e950cded6c71fa84ee5bf'),
        'sysroot-deque': ('Rust 1.95.0 Wave 20 VecDeque methods', 'unattributed-b',
            'a776a9d64d702d5c7f4e51b21a730028efe13b69720ee1cdf014a26ea57faf8a',
            '02e19e8ef2342a454c3e5daecd3cfebf15ab17d50e4318eed73a54c048e362e6'),
        'sysroot-drift': ('Rust 1.95.0 Wave 20 drift wrappers', 'unattributed-b',
            '8762c004e4a3f98c756faf5f013b0c85cfcdf5d7c19ccbbf69961c2adcda3e65',
            '2c0edf96112dd1c33ecb3877f4c4fcf863046645315454d082d24b22ac06a3b3'),
        'sysroot-enums': ('Rust 1.95.0 Wave 20 map and deque destructors', 'unattributed-b',
            '0993755f6dba5aa11eaa35af3697d6cc7b4512d1d898a2e7ffd482657400593e',
            'bdc0359bc486df8178e41d0bb16f5326d16e53309fdd8f3ffee621744bed0b8d'),
        'sysroot-glue': ('Rust 1.95.0 Wave 20 cleanup layouts', 'unattributed-b',
            '223a79b234bd796135e4e8852adbb42453fea4357cc58ae9a389789a8f6bd685',
            'db475c0ed75857ce8413c5e75b31f8c237d93d4dda5701bf9456de152313e840'),
        'sysroot-maps': ('Rust 1.95.0 Wave 20 map and hex methods', 'unattributed-a',
            'feb9536aeea0ef55125eae0ca5f80e92f4e436e58000ef1ca3b4db7d9c97d691',
            '1e261268a326c869cbee2dc7aed1e8e356f7b7bf19ff162ac05e6e28faf1b7cf'),
        'sysroot-owned': ('Rust 1.95.0 Wave 20 owned-value cleanup and sorting', 'unattributed-a',
            '88738b48fa4bfcd5d73a829c78ece842f9d4775321efda8eb6715e2a91e31c6d',
            '60b4da6b1affb4ccc12544fca6c48dde18b4a4c925d8fed6c180ec544ab42df9'),
        'sysroot-teardown': ('Rust 1.95.0 Wave 20 teardown callers', 'unattributed-a',
            '1bf8b268615f20c600d32f18e8057914a64e5debb41b3c2bf52abc2580dc4ab8',
            '3215be6b3fad11110aa936612f1dbc075276a87457b9cdda0244fe0a21c19bc0'),
        'sysroot-neighbors': ('Rust 1.95.0 Wave 20 neighboring cleanup helpers', 'unattributed-a',
            'fcef38dfd0bf079f2690939e47f0717b63726dc1f789c4b9517a0795101a6d76',
            '093ee01d4c1f44b0d8104e8cef6b91cbb4d5f5b631e6cb3a585511d0016bb653'),
        'sysroot-descriptors': ('Rust 1.95.0 Wave 20 visitors and Debug references', 'unattributed-a',
            'c4f2f6dd3724fa22069bdd582cc86dfcd2a0fd67c4025c608bda4816ea6eab4f',
            '0af06f9a905a99d5b30ba626f9091d0df7b845d79b7e1c5b536daef0c5c4f9c8'),
        'sysroot-transport': ('Rust 1.95.0 Wave 20 transport cleanup callers', 'unattributed-a',
            '525918fc5ae13f4e198c8e1923970a24dd7a7a7281b35c58e8ccec2a42f3b888',
            '018025d887cc17ae5f194d94fd9a106706c914cd4349a11edc46cfe1cc366552'),
        'sysroot-format': ('Rust 1.95.0 Wave 20 Debug methods', 'unattributed-b',
            'e7004791af26773de5e2cedcbdb1ffeeb231b62abced6ee50f35fc44c0449d85',
            '9d541b230b05de8b72ba4a7dacf69dfb2053b580d091acc65174e97089815f2b'),
    }.get(name)
    if sysroot:
        kind, prefix, report_sha, archive_sha = sysroot
        packet = f"research/work-items/RE-002-node115-hashbrown-wave20-{name.removeprefix('sysroot-')}-link/"
        basis = 'Compiler and registered helper candidates with whole-body trials. Layout attribution only.'
    if name == 'btree-splits':
        packet = 'research/work-items/RE-002-node115-hashbrown-collection-splits-link/'
        kind = 'Rust BTreeMap recursive insertions'
        basis = 'Distinct compiler members and full-body trials constrain each split helper.'
    if name == 'btree-strides':
        packet = 'research/work-items/RE-002-node115-btree-strides/'
        kind = 'Rust 1.95.0 BTree removal and drop layouts'
        basis = 'Disjoint witnesses supply shared operands for BTree removal and cleanup.'
    if name == 'btree-tracking-layouts':
        packet = 'research/work-items/RE-002-node115-btree-tracking-layouts/'
        kind = 'Rust 1.95.0 BTree removal tracking'
        basis = 'Separate panic sites and compiler layouts constrain BTree removal calls.'
    if name == 'tokio-scheduler':
        packet = 'research/work-items/RE-002-node115-tokio-scheduler-link/'
        kind = 'Rust Tokio scheduler'
        basis = 'Independent runtime, TLS and table witnesses constrain the scheduler references.'
    if name == 'indexmap-hash-calls':
        packet = 'research/work-items/RE-002-node115-indexmap-hash-calls-link/'
        kind = 'Rust IndexMap hash calls'
        basis = 'Independent SipHash uses identify the hash calls.'
    if name == 'tokio-connect-drops':
        packet = 'research/work-items/RE-002-node115-tokio-connect-drops-link/'
        kind = 'Rust Tokio connect and scheduler cleanups'
        basis = 'Separate runtime references and cleanup calls constrain the drop helpers.'
    if name == 'tokio-runtime-cores':
        packet = 'research/work-items/RE-002-node115-tokio-runtime-cores-link/'
        kind = 'Rust Tokio runtime cores'
        basis = 'Separate runtime references and cleanup calls constrain the core helpers.'
    if name == 'tokio-cell':
        packet = 'research/work-items/RE-002-node115-tokio-cell-link/'
        kind = 'Rust Tokio task cells'
        basis = 'Scheduler slots and separate task vtables identify the drop and handoff methods.'
    if name == 'tokio-peer':
        packet = 'research/work-items/RE-002-node115-tokio-peer-link/'
        kind = 'Rust Tokio task methods'
        basis = 'The other task methods constrain each withheld call and TLS reference.'
    if name == 'tokio-output':
        packet = 'research/work-items/RE-002-node115-tokio-output-link/'
        kind = 'Rust Tokio task results'
        basis = 'Outside task methods constrain output and task-local references.'
    if name == 'json-variant-ends':
        packet = 'research/work-items/RE-002-node115-json-variant-ends-link/'
        kind = 'Rust JSON variant ends'
        basis = 'Separate serialization witnesses constrain variant terminators.'
    if name == 'json-parser-terminators':
        packet = 'research/work-items/RE-002-node115-json-parser-terminators-link/'
        kind = 'Rust JSON parser terminators'
        basis = 'Outside parser functions identify errors and input handling.'
    if name == 'tokio-binding':
        packet = 'research/work-items/RE-002-node115-tokio-binding-link/'
        kind = 'Rust Tokio task bindings'
        basis = 'Caller and task table evidence identifies creation methods for bound tasks.'
    if name == 'tokio-owned':
        packet = 'research/work-items/RE-002-node115-tokio-owned-link/'
        kind = 'Rust Tokio owned tasks'
        basis = 'Paired scheduling paths distinguish owned task methods.'
    if name == 'tokio-paired-tasks':
        packet = 'research/work-items/RE-002-node115-tokio-paired-tasks-link/'
        kind = 'Rust Tokio paired tasks'
        basis = 'Separate dispatch paths and scheduling table pairs constrain the binding operands.'
    if name == 'json-position-errors':
        packet = 'research/work-items/RE-002-node115-json-position-errors-link/'
        kind = 'Rust JSON position errors'
        basis = 'Separate deserialization error helpers constrain source position updates.'
    if name == 'tokio-channel-cleanup':
        packet = 'research/work-items/RE-002-node115-tokio-channel-cleanup-link/'
        kind = 'Rust Tokio channel cleanup'
        basis = 'Separate channel methods and source locations constrain caller cleanup references.'
    if name == 'tokio-channel-guards':
        packet = 'research/work-items/RE-002-node115-tokio-channel-guards-link/'
        kind = 'Rust Tokio channel guards'
        basis = 'Separate closure and destructor paths constrain the channel references.'
    if name == 'json-container-lookahead':
        packet = 'research/work-items/RE-002-node115-json-container-lookahead-link/'
        kind = 'Rust JSON container lookahead'
        basis = 'Independent readers constrain the map and sequence lookahead fields.'
    if name == 'json-primitive-visitors':
        packet = 'research/work-items/RE-002-node115-json-primitive-visitors-link/'
        kind = 'Rust JSON primitive visitors'
        basis = 'Out-of-group parser references constrain float and integer visitor operands.'
    if name in JSON_PROBES:
        packet = f'research/work-items/RE-002-node115-{name}-link/'
        kind, basis, report_sha, code_sha = JSON_PROBES[name]
    if name == 'json-string-visitors':
        packet = 'research/work-items/RE-002-node115-json-string-visitors-link/'
        kind = 'Rust JSON string visitors'
        basis = 'Independent reader witnesses identify string error and cleanup references.'
    if name == 'json-content':
        packet = 'research/work-items/RE-002-node115-json-content-link/'
        kind = 'Rust JSON content methods'
        basis = 'The compiler call patterns and a separate allocator build distinguish the clone paths.'
    if name == 'tokio-abort':
        packet = 'research/work-items/RE-002-node115-tokio-abort-link/'
        kind = 'Rust Tokio abort callback'
        basis = 'Other task vtable entries and their common callee constrain each abort path.'
    if name == 'tokio-harness':
        packet = 'research/work-items/RE-002-node115-tokio-harness-link/'
        kind = 'Rust Tokio task harness'
        basis = 'Independent compiler builds and disjoint TLS witnesses constrain the runtime references.'
    if name == 'sysinfo-threadpool':
        packet = 'research/work-items/RE-002-node115-sysinfo-threadpool-link/'
        kind = 'Rust textwrap and threadpool'
        basis = 'Section order and independent TLS references constrain shared operands.'
    if name == 'serde-json-zmij':
        packet = 'research/work-items/RE-002-node115-serde-json-zmij-link/'
        kind = 'Rust serde_json floating-point callers'
        basis = 'A disjoint compiled zmij writer and its unique slot complete the held-out calls.'
    if name == 'serde-json-callers':
        packet = 'research/work-items/RE-002-node115-serde-json-callers-link/'
        kind = 'Rust serde_json and serde_core callers'
        basis = 'Separate earlier and later callers agree on repeated targets. Prior labels identify the census.'
    report, archive = packet + 'linked-comparison.json', packet + 'linked-code.bin'
    if packet.rstrip('/').rsplit('/', 1)[-1] in withdrawn_packets():
        return  # node-placed credit withdrawn by RE-001-node115-placed-credit-revert
    if name in ('nested-drops', 'drop-layouts'):
        packet = f'research/work-items/RE-002-node115-l1map-{name}/'
        report, archive = packet + 'comparison.json', packet + 'placed.bin'
        kind = 'Rust 1.95.0 nested map drop glue'
        basis = 'Tree iterator calls use separate whole-function matches. Layout attribution only.'
        if name == 'drop-layouts':
            kind = 'Rust 1.95.0 L1Map drop layouts'
            basis = 'Unique complete match among the tested iterator layouts.'
    raw, code = (ROOT / report).read_bytes(), (ROOT / archive).read_bytes()
    doc = json.loads(raw)
    if not (doc['target_sha256'] == TARGET_SHA256):
        raise AssertionError()
    if sysroot:
        if not (sha(raw) == report_sha and sha(code) == archive_sha):
            raise AssertionError()
        prior = {r['id']: r for r in doc['prior_substitutions']}
    elif name == 'btree-splits':
        if not (sha(raw) == '186ec13fe5543ce12f3f25ecef69bbab8c1f2dd8c304e3c60a4a83be7615f090'):
            raise AssertionError()
        if not (sha(code) == '11b74b76691fdfbed42cab7ef07a62b6284e9f37d6b98d2a7d182df5e264e354'):
            raise AssertionError()
    elif name == 'hashbrown-reserve':
        if not (sha(code) == '0fe148c76519cd722aae1bc6860321edbc6dca6666716c87e4dfe403469ec2b2'):
            raise AssertionError()
    elif name == 'hashbrown-raw':
        if not (sha(code) == '5d2a7d7f353f57ce3b51ce200286f15fcbdd31b865f61e6ca95f95e631b04e08'):
            raise AssertionError()
    elif name == 'clap-vendor-dispatch':
        if not (sha(code) == '0328f6dbb51a9e8c4e46f2d1e65c768f0b5ef65750ffa2e1a46a879445c273a0'):
            raise AssertionError()
    elif name == 'indexmap-version':
        if not (sha(code) == '6cdf71f19f32f0aa4a048f5270f6725cb65e8966ca2fe2be4f60dc27c87ce063'):
            raise AssertionError()
    elif name == 'indexmap-wave4':
        if not (sha(code) == '1bc2da58e3d4b221275a24ab5fcec90b2d540356e815f7f98c76fb629d7055be'):
            raise AssertionError()
    elif name == 'indexmap-swap':
        if not (sha(raw) == 'fa723d5e25e29f38ad14e62a33fdb50e1ae420860a68a21d1715647159f42bd4'):
            raise AssertionError()
        if not (sha(code) == '5f1790dd9402f5ad8591c6bc33c13abfc3bbf1a2808b16f471c1ca20cdb2bd80'):
            raise AssertionError()
    elif name == 'indexmap-unique':
        if not (sha(raw) == 'b9b3fcfe0f2d00020ed5db75c403acfe44f93a9f5be5c4ff0a698084123c421f'):
            raise AssertionError()
        if not (sha(code) == '72bb5823af68f18c305fd3655fa93f0abe5eb034301d1ddf4af8fcf09ca5953b'):
            raise AssertionError()
    elif name == 'indexmap-insert':
        if not (sha(raw) == '6eaaa260a333757a6c7d0b3321dc75c12b754407822e17436ae230d3f9b76034'):
            raise AssertionError()
        if not (sha(code) == '7bc893f1c1a41a107682096122e3a778f1854d1c3e512f71b73e4e6ed8de3279'):
            raise AssertionError()
    elif name == 'tokio-scheduler':
        if not (sha(raw) == 'a2a823408e94775c49d0fbbb20fb71c82db4d4c8db6f3914fa95c0e444460736'):
            raise AssertionError()
        if not (sha(code) == '01db1ae1f8dcaa3fb5c9e85956e15f4a4e6a5407b0eeeaca84dc8755d8e0fa72'):
            raise AssertionError()
    elif name == 'indexmap-hash-calls':
        if not (sha(raw) == '3dfbb7f69c1bb23ee3d1e68a77e4ff5a3ea2d5ba9ab67211a2ca5a8a1c632cc3'):
            raise AssertionError()
        if not (sha(code) == 'a385e719cd70467a4d34b58681405eea6ca45adfd13899642281f7a5bfe73a9d'):
            raise AssertionError()
    elif name == 'tokio-connect-drops':
        if not (sha(raw) == 'a4c5a6e2a7145d4fcd550692fe95bf0172251b5b89f7ae980f556c6b52e86253'):
            raise AssertionError()
        if not (sha(code) == 'f3fc4f80154a865137a0a04b86177d1b3ffea9322aafbe45a81d19dc6091d7dc'):
            raise AssertionError()
    elif name == 'tokio-runtime-cores':
        if not (sha(raw) == 'eebc700c2b8b0bf2b21c2eaad29cb586a89e15b23f7278b6da8217b46a1d0b71'):
            raise AssertionError()
        if not (sha(code) == 'bad747298613aa25219464f6efffed374aad9a5547747064de1fc543a407da67'):
            raise AssertionError()
    elif name == 'tokio-cell':
        if not (sha(raw) == '16d4eded0023576c4262585fceef239676b729a48c475c4acde37e626fcc31d7'):
            raise AssertionError()
        if not (sha(code) == '4574458f975a4ebbe06921961fd6317a87140dc2ef984afea935b2d8cd66e0b9'):
            raise AssertionError()
    elif name == 'tokio-peer':
        if not (sha(raw) == 'a1ba8df4b43d364cb6fa40ec62341d65c825a05732ca3dd5293e438692b1a33e'):
            raise AssertionError()
        if not (sha(code) == '6c35454074c0d74360546c37e14e9d6d6960ccbad07cd06a5e3653f856ad0ab9'):
            raise AssertionError()
    elif name == 'tokio-output':
        if not (sha(raw) == '4afaa4cdcfdb7f61280600be70fce8473e670688449836fef2a2e03864b4218b'):
            raise AssertionError()
        if not (sha(code) == '29b0fec2ba249a731a7442f1a7b3c2a35567c3ddce2f517f1d4aaa4b8bc201f8'):
            raise AssertionError()
    elif name == 'json-variant-ends':
        if not (sha(raw) == '09ff1a52aae76a7c31399c0e91ce3b1c72fa0c9427c695b6d8859a7d1d974e03'):
            raise AssertionError()
        if not (sha(code) == 'f5eeacee4cc559d3aeee59073424586f06a880f568c77f98463a35d9ceb957cb'):
            raise AssertionError()
    elif name == 'json-parser-terminators':
        if not (sha(raw) == '9da573a57c8cba208da423b25853b32f82dc83dad7c95d4f35dc85cda3dd57f7'):
            raise AssertionError()
        if not (sha(code) == '76b2e5e871e6d2241ef55b0eb92694902345336e640360678b7a2068f0037958'):
            raise AssertionError()
    elif name == 'tokio-binding':
        if not (sha(raw) == 'f8565e4f385c9d4011402eed78709dd8a8d6bf84a728963f92bd8d21801a4cd3'):
            raise AssertionError()
        if not (sha(code) == '00e68d8d20248d4ac9e0473fd901a52159cac1c736c974f93de2fddfea0b08ec'):
            raise AssertionError()
    elif name == 'tokio-owned':
        if not (sha(raw) == 'e5a27a0ba75a0d89f1c107f8e0fe9f30a5403b4c221552e014cea0f44603c96d'):
            raise AssertionError()
        if not (sha(code) == 'b2e9d693a0c6a3b4d908e54f334b831a7b9098184c20bad6075d214f123fbbb5'):
            raise AssertionError()
    elif name == 'tokio-paired-tasks':
        if not (sha(raw) == '7c0548af908d1d1258d97cd8b464948111fa70274525909b8e1b10723ea23571'):
            raise AssertionError()
        if not (sha(code) == 'b6ee08f9f6ead1e405d63e68bf534cb17ab37315c575fed45eb34624f2060a43'):
            raise AssertionError()
    elif name == 'json-position-errors':
        if not (sha(raw) == 'ef75b1097ddcb1921844c77432cca9e1990d64a9c66a5e97b314cd5ca3b286e6'):
            raise AssertionError()
        if not (sha(code) == '6fcfdee9cc8b1f1ae9d34717102f22a49ee4e253da8ef59111318866ce554f56'):
            raise AssertionError()
    elif name == 'tokio-channel-cleanup':
        if not (sha(raw) == '204ac7ad10ee82c11c4cbfb30f2bc1b3c6a1e994bf2590cf87c25688770004f8'):
            raise AssertionError()
        if not (sha(code) == 'bde35178b592c8960ee5c08816345b499bb83c2d70a32910b2046b97490cef70'):
            raise AssertionError()
    elif name == 'tokio-channel-guards':
        if not (sha(raw) == '62d2841279c61baa9a0d9cf1ff31e579d0adb10836159acdb1b0228530f6f4bc'):
            raise AssertionError()
        if not (sha(code) == '06c235acb409c273d7bc0395fe54e83debda8eeae351cb77761affac06f244c3'):
            raise AssertionError()
    elif name == 'json-container-lookahead':
        if not (sha(raw) == '0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a'):
            raise AssertionError()
        if not (sha(code) == 'd2a5d679294f00f4748a92ac309ccdc90f904149a92c8924af7c2899b19b4a0c'):
            raise AssertionError()
    elif name == 'json-primitive-visitors':
        if not (sha(raw) == '5f9040c2726f1515ebb5638fb9c0340ba319bb2fe62d8184a44f71fd5d287ac9'):
            raise AssertionError()
        if not (sha(code) == '0e4f2b21ab448ca77d422ba4131850fef8086e1a09f7baeda640511f46149340'):
            raise AssertionError()
    elif name in JSON_PROBES:
        if not (sha(raw) == report_sha and sha(code) == code_sha):
            raise AssertionError()
    elif name == 'json-string-visitors':
        if not (sha(raw) == '8b4a896a956986ed08cf4cf5b82370f7a326050f88cac11a3e87c4e5af83233a'):
            raise AssertionError()
        if not (sha(code) == '9a58bd3b6911aca2720cb1790028a30b9fd15fa67f0bca3becd62835b5df5be3'):
            raise AssertionError()
    elif name == 'json-content':
        if not (sha(raw) == 'b50674e750c1700bf9f1b82248381fec8632675ce77deafebabde98ceb793d26'):
            raise AssertionError()
        if not (sha(code) == '80f25e2e5b0bbeb378b9fb285e2796ba76b06fe91cda13052e93578c60eadecb'):
            raise AssertionError()
    elif name == 'tokio-abort':
        if not (sha(raw) == 'cbb6f2ec632095273201ce2875f24d192a1cdbe25c04425db63802c8625c284d'):
            raise AssertionError()
        if not (sha(code) == 'e3639993a7172563ac3f5616dc01978625b7d783c884d101ea0557a7df218cf0'):
            raise AssertionError()
    elif name == 'tokio-harness':
        if not (sha(raw) == '018811cc87f6ac7f4e1084a13b22f858e734e26096b601756af60fc46f0d3857'):
            raise AssertionError()
        if not (sha(code) == '087cfaf25bcd8f938dd4fc12dfca753d020db1d107a2c7df7456304fb2eeee30'):
            raise AssertionError()
    elif name == 'indexmap-insert-cleanup':
        if not (sha(raw) == 'c2cf35266705a0ffe4428991fd524cbb46d72a0eed03842ff3bb98af811555e5'):
            raise AssertionError()
        if not (sha(code) == '3766851838a0b58a5412485f4d3ce8fae5a30ac522ba8ac662cc4159d3f966a7'):
            raise AssertionError()
    elif name == 'indexmap-unique-payload':
        if not (sha(raw) == 'd17b1a670af2d8382b59b0bc76a906dfc337f303800598ba603489075eeb9ca3'):
            raise AssertionError()
        if not (sha(code) == '00ca91066e86e0b71c71901145e423bd9c5f2e3b4eeaebee45b22ab39d89842e'):
            raise AssertionError()
    elif name == 'indexmap-unique-return':
        if not (sha(raw) == '2fa8b0b0d662e328753e0cea078620bf0fccb7d98ab4988e623908b850200c9f'):
            raise AssertionError()
        if not (sha(code) == '481285257a32723b169687969d60ace2417a8911eb1b81391ac65f918ff7c824'):
            raise AssertionError()
    elif name == 'indexmap-vector-alias':
        if not (sha(raw) == '8280e5b4ce239acfcd0aaf0d4c7d0c5735da23b571065d1a6e2bd19e926bcfde'):
            raise AssertionError()
        if not (sha(code) == '0ba5de161af2a51dae27240cda11c20871a895927cd6a9d7c6fa24b16178a01c'):
            raise AssertionError()
    elif name == 'indexmap-recursive':
        if not (sha(raw) == '49f217d7e7c608f1e5268313dc7574ac06f407d75338a9af8b49822a65d2de41'):
            raise AssertionError()
        if not (sha(code) == '0cb35be4f53a010050ab34c88ffde11a65524f28523a07c15fe89237e22b9e33'):
            raise AssertionError()
    elif name == 'indexmap-sibling':
        if not (sha(raw) == 'bdbc65c8c41c4fa5062b5275f502ea879f62190158674dc65ec6a09c7ed1e216'):
            raise AssertionError()
        if not (sha(code) == '8eaa737a27783a75f7919fc218557a7be76c5e44eb3ebbc2c00cb82f0ebf6b27'):
            raise AssertionError()
    elif name == 'indexmap-insert-twins':
        if not (sha(raw) == '635d045bf890c3eab4e81450783f578c56991ef05c35c3b22949b171d050cb97'):
            raise AssertionError()
        if not (sha(code) == 'a9c3ba4e764cd6e912b5369a3cb4579742001ffda9a0e810ee3827b6313f3a0b'):
            raise AssertionError()
    elif name == 'sysinfo-threadpool':
        if not (sha(raw) == '96b5b4327e139ed98b04a87e39aec0006f42dcd10fc2c53b582023876db294af'):
            raise AssertionError()
        if not (sha(code) == 'c295bd08696dfcf98e116333601c21421f42fc3fd1a92aa6d628351ee8610ce1'):
            raise AssertionError()
    elif name == 'serde-json-zmij':
        if not (sha(raw) == 'd938635238a6aa1347e61e03c6096d6cb9279d19a9184f912a7930cdbcf98dd6'):
            raise AssertionError()
        if not (sha(code) == '96f43740a0af9014f6627be15781d376684a35b13977e42b1490af72072fc343'):
            raise AssertionError()
    elif name == 'indexmap-nested':
        if not (sha(code) == 'f389f26bf097f02dc7ae1796b2d35c3679232173dc764ad39067e743d002d742'):
            raise AssertionError()
    elif name == 'indexmap-key':
        if not (sha(code) == '13e3881eef78ff9a284f9b40fa3803e1d0f3f9dd69da8d8257650a596d0218e1'):
            raise AssertionError()
    elif name == 'clap-error-methods':
        if not (sha(code) == '45573c3e3d445b57942ab1f7b6ec8e5c0a6b357800d2fe56a361032d04f3ee4a'):
            raise AssertionError()
    elif name == 'indexmap-secondary':
        if not (sha(code) == '2d3447ed0d6c08fc8290270a757fd8a841c850a973723254c973b22ebae9686c'):
            raise AssertionError()
    elif name == 'clap-drop-runs':
        if not (sha(code) == '3c486a767b3e78cac086f3984c2368171d15bc440c7ad9598988f0d072c14e2b'):
            raise AssertionError()
    elif name == 'indexmap-drop-family':
        if not (sha(code) == '9255f7c0a6ca27675e2d1911c9551fb733008644986eafca775f94c91453a140'):
            raise AssertionError()
    elif name == 'indexmap-stride':
        if not (sha(code) == 'c6f29027ab88e7bec0bbd8f6007e459549c8fe046eb60f9617e1b4e689eb41fa'):
            raise AssertionError()
    elif name == 'indexmap-parent':
        if not (sha(code) == '31635133c5c365da9797d50b5805af10f3d825a937cfacbf3500abdb9a513bed'):
            raise AssertionError()
    elif name == 'indexmap-drop':
        if not (sha(code) == '3d8f1bea473aa39fb11263f71582c8496483632788380e82df83a2f93bb0ba5f'):
            raise AssertionError()
    elif name == 'indexmap-cleanup':
        if not (sha(code) == 'b3cd2215f915fd88cec2f73a70c8628a3dcbf46175989ca3a7039019c7a2def8'):
            raise AssertionError()
    elif name == 'drop-layouts':
        if not (sha(code) == '16a50f7c26de9cbdd2a97700ca8b58d3fb13de8d17152a574072b7187a0cc415'):
            raise AssertionError()
    elif name == 'nested-drops':
        if not (sha(code) == 'a3a862ddae8111ecdd6a0a3239e77adef518e704ac8c317357ff7e679e02b867'):
            raise AssertionError()
    elif name == 'rmp-encode':
        # The mixed encoder archive also contains pre-Wave-20 and new FDEs.
        if not (sha(code) == 'a42883f07295ea15c559b7c35269bf519b1796472a69b75de126487b7dffe2b3'):
            raise AssertionError()
    elif name == 'rmp-serializer':
        if not (sha(code) == 'b17e333464b701115a3d930019a73649b50ef850b520b09390dd7c9c6aedebc8'):
            raise AssertionError()
    elif name == 'rmp-visitor-runs':
        if not (sha(code) == '187f6e0eacba3a304cf247600958c17a183f0133497a093c59f99a5483f55f60'):
            raise AssertionError()
    elif name == 'rmp-visitor-peer':
        if not (sha(code) == 'cb8d1ce5716fec6318023fb00e41096161f5d26bfdccdfc10e40355deac760bf'):
            raise AssertionError()
    elif name == 'serde-json-callers':
        if not (sha(raw) == '4ed18ae6ec63bb23f58deaad10bfae1828a76e30cdc78ab7806977e51cb38b52'):
            raise AssertionError()
        if not (sha(code) == '441b95bc6feb4e18360a2bdbc134dddce8cc2b40bb89771798f100fef99af04f'):
            raise AssertionError()
    elif name == 'rmp-shared':
        if not (sha(code) == '3dc15225daabd970e23c82b62c50d29e2364111df75e80115976d542e5b5b4e4'):
            raise AssertionError()
    elif name in ('tokio-runtime', 'tokio-worker', 'tokio-timer', 'rayon'):
        if not (sha(code) == doc['code_sha256']):
            raise AssertionError()
    else:
        if not (sha(code) == doc['linked_sha256']):
            raise AssertionError()
    if not (len(code) == expected_bytes):
        raise AssertionError()
    evidence.update({report: sha(raw), archive: sha(code)})
    by_id = {w['id']: w for w in merged}
    seen = set()
    # Recheck independently predicted bodies without replacing exact peers.
    peers = 'research/work-items/RE-002-node115-collections-peer-relocations/'
    previous = None
    for rec in doc['records']:
        if name in ('nested-drops', 'drop-layouts'):
            # The same layouts also occur outside Wave 20 and in prior placements.
            uid = f"node115-w20-unattributed-b-{rec['start']:x}"
            if uid not in by_id or by_id[uid]['relocations'] is None:
                continue
            if not (rec['source_body_sha256'] == rec['target_sha256'] and len(rec['fields']) == 2):
                raise AssertionError()
            rec = dict(rec, offset=rec['source_offset'], length=rec['end']-rec['start'],
                       sha256=rec['target_sha256'])
        else:
            uid = rec['id']
        if name == 'indexmap-wave4' and uid.startswith('node115-w4-thinlto-vendored-crates-'):
            continue
        if indexmap or hashbrown:
            # Retain trials in their archives without registering them as placements.
            if not (uid.startswith('node115-w20-vendored-deps-')):
                raise AssertionError()
            if not (rec['fields'] and all(f['basis'] in ('direct', 'trial') for f in rec['fields'])):
                raise AssertionError()
            direct = all(f['basis'] == 'direct' for f in rec['fields'])
            if not (direct == (rec['direct_raw_equal_bytes'] == rec['length'])):
                raise AssertionError()
            if not direct:
                continue
        if not (uid not in seen):
            raise AssertionError()
        if name in ('location-order', 'rmp-encode', 'rmp-serializer', 'rmp-shared', 'tokio-runtime',
                    'l1map-entries', 'tokio-worker', 'rmp-visitor-peer', 'rmp-visitor-runs',
                    'tokio-timer', 'sysroot-shared-bindings', 'demangle-layout',
                    'rayon', 'l1map-recursion-users', 'clap-core-dispatch', 'clap-drop-runs',
                    'clap-vendor-dispatch', 'clap-error-methods', 'btree-strides', 'btree-splits',
                    'btree-tracking-layouts', 'sysinfo-threadpool', 'tokio-harness',
                    'indexmap-hash-calls', 'tokio-scheduler', 'tokio-peer', 'tokio-cell', 'json-content',
                    'tokio-channel-cleanup', 'tokio-channel-guards',
                    'json-container-lookahead', 'json-primitive-visitors', 'json-string-visitors',
                    'tokio-output', 'json-variant-ends', 'json-parser-terminators', 'json-position-errors',
                    'tokio-binding', 'tokio-owned', 'tokio-paired-tasks') and not uid.startswith(W20_PREFIX):
            continue
        if name in ('rmp-encode', 'rmp-serializer', 'rmp-shared', 'rmp-visitor-peer', 'rmp-visitor-runs'):
            if not (uid.startswith('node115-w20-rmp-serde-a-')):
                raise AssertionError()
        elif name == 'l1map-entries':
            if not (uid.startswith('node115-w20-fp-base-node-forks-foundation-')):
                raise AssertionError()
        elif name in ('mono', 'deque', 'location-order', 'l1map-recursion-users',
                       'l1map-queue-users', 'l1map-queue-aliases', 'btree-strides', 'btree-splits',
                       'btree-tracking-layouts'):
            if not (uid.startswith('node115-w20-sysroot-mono-')):
                raise AssertionError()
        elif name in ('enum', 'enum-pair', 'vec-cleanup', 'drop-loop', 'deque-cleanup',
                       'iterator-owner', 'clone-growth', 'tokio-runtime', 'tokio-worker',
                       'tokio-timer', 'sysroot-shared-bindings', 'demangle-layout', 'rayon', 'sysinfo-threadpool'):
            if not (uid.startswith('node115-w20-unattributed-b-')):
                raise AssertionError()
        elif name in ('clap-core-dispatch', 'clap-drop-runs', 'clap-vendor-dispatch', 'clap-error-methods'):
            if not (uid.startswith('node115-w20-unattributed-a-') and rec['dependency'] == 'rust-core'):
                raise AssertionError()
        elif name in ('serde-json-callers', 'serde-json-zmij'):
            if not (uid.startswith(('node115-w20-serde-json-a-', 'node115-w20-serde-json-b-'))):
                raise AssertionError()
            if not (rec['census_id'] == 'node115-w20-serde-json-b-' + uid.rsplit('-', 1)[1]):
                raise AssertionError()
        elif name == 'indexmap-hash-calls':
            if not (uid == rec['census_id'] == 'node115-w20-unattributed-a-2b6e540'):
                raise AssertionError()
        elif name == 'tokio-scheduler':
            if not (uid in {'node115-w20-vendored-deps-5ce2260', 'node115-w20-unattributed-b-5cf3350',
                           'node115-w20-unattributed-b-5cf79d0', 'node115-w20-unattributed-b-5cf88d0'}):
                raise AssertionError()
        elif name in ('tokio-peer', 'tokio-cell', 'tokio-runtime-cores'):
            if not (uid.startswith(('node115-w20-vendored-deps-', 'node115-w20-unattributed-a-'))):
                raise AssertionError()
        elif name == 'json-variant-ends':
            if not (uid.startswith('node115-w20-serde-json-b-')):
                raise AssertionError()
        elif name in ('tokio-channel-cleanup', 'tokio-channel-guards', 'tokio-connect-drops'):
            if not (uid.startswith('node115-w20-unattributed-a-')):
                raise AssertionError()
        elif name in ('json-container-lookahead', 'json-string-visitors'):
            if not (uid.startswith('node115-w20-serde-json-a-')):
                raise AssertionError()
        elif name == 'json-primitive-visitors' or name in JSON_PROBES:
            if not (uid.startswith(('node115-w20-serde-json-a-', 'node115-w20-serde-json-b-'))):
                raise AssertionError()
        elif name == 'json-position-errors':
            if not (uid == 'node115-w20-serde-json-b-2cf8390'):
                raise AssertionError()
        elif name == 'json-parser-terminators':
            if not (uid.startswith('node115-w20-serde-json-a-')):
                raise AssertionError()
        elif name in ('tokio-output', 'tokio-binding', 'tokio-owned', 'tokio-paired-tasks'):
            if not (uid.startswith('node115-w20-vendored-deps-')):
                raise AssertionError()
        elif name == 'json-content':
            if not (uid in ('node115-w20-unattributed-b-5c4e660', 'node115-w20-unattributed-b-5c4e900')):
                raise AssertionError()
        elif name == 'tokio-abort':
            if not (uid.startswith('node115-w20-vendored-deps-') and rec['length'] == 58):
                raise AssertionError()
        elif name == 'tokio-harness':
            if not (uid == 'node115-w20-vendored-deps-5ce13c0' and rec['length'] == 58):
                raise AssertionError()
        elif sysroot:
            if not (uid.startswith(f'node115-w20-{prefix}-') and rec['census_id'] == uid):
                raise AssertionError()
        elif not (indexmap or hashbrown):
            if not (uid.startswith(('node115-w20-unattributed-a-', 'node115-w20-unattributed-b-'))):
                raise AssertionError()
        seen.add(uid)
        w = by_id[uid]
        if name in ('rmp-encode', 'rmp-serializer', 'rmp-shared', 'rmp-visitor-peer', 'rmp-visitor-runs'):
            label = 'rmp (0.8.14) ' if name == 'rmp-encode' else 'rmp-serde (1.3.0) '
            if name == 'rmp-visitor-runs':
                label = 'serde_core (1.0.229) '
                if not (rec['group'] == 'prior' and len(rec['fields']) == 5 and rec['proof']):
                    raise AssertionError()
            if name == 'rmp-visitor-peer':
                label = 'serde_core (1.0.229) '
                if not (rec['group'] == 'prior' and len(rec['fields']) == 5 and rec['anchor'] != w['start']):
                    raise AssertionError()
            if not (w['dependency'] == 'vendored-crates' and w['label'].startswith(label)):
                raise AssertionError()
            if not (rec['control_mismatches'] > 0):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif sysroot:
            if not (w['dependency'] == rec['dependency']):
                raise AssertionError()
            if w['dependency'] == 'vendored-crates':
                if name == 'sysroot-maps':
                    if not (w['label'].startswith(('hashbrown (', 'const-hex ('))):
                        raise AssertionError()
                elif name == 'sysroot-descriptors':
                    if not (uid.endswith(('-1511ba0', '-26f9ef0')) and w['label'].startswith('impl-serde (0.4.0) ')):
                        raise AssertionError()
                elif name == 'sysroot-neighbors':
                    if not (uid.endswith('-2cd83b0') and w['label'].startswith('openssl (0.10.82) ')):
                        raise AssertionError()
                else:
                    if not (name == 'sysroot-teardown' and uid.endswith('-15c86f0') and w['label'].startswith('hyper (0.14.29) ')):
                        raise AssertionError()
            else:
                if not (w['dependency'] in ('rust-core', 'rust-alloc')):
                    raise AssertionError()
            if not (rec['target_body_sha256'] == w['target_body_sha256'] and rec['control_mismatches'] > 0):
                raise AssertionError()
            if not ((uid in prior) == (w['evidence'] == peers + 'comparison.json')):
                raise AssertionError()
            if uid in prior:
                if not (w['relocations'] and w['source']['body_sha256'] == prior[uid]['source_body_sha256']):
                    raise AssertionError()
            original = rec['unlinked_sha256']
        elif name == 'btree-splits':
            if not (w['dependency'] == rec['dependency'] == 'rust-alloc'):
                raise AssertionError()
            if not ('insert_recursing' in w['label'] and rec['control_mismatches'] > 0):
                raise AssertionError()
            if not (rec['target_body_sha256'] == w['target_body_sha256']):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif name in ('serde-json-callers', 'serde-json-zmij'):
            if not (w['dependency'] == rec['dependency'] == 'vendored-crates'):
                raise AssertionError()
            if not (rec['control_mismatches'] > 0 and rec['target_body_sha256'] == w['target_body_sha256']):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif name == 'indexmap-hash-calls':
            if not (w['dependency'] == rec['dependency'] == 'vendored-crates'):
                raise AssertionError()
            if not (rec['control_mismatches'] > 0 and rec['target_body_sha256'] == w['target_body_sha256']):
                raise AssertionError()
            if not (rec['fields'] and all(f['basis'] == 'direct' for f in rec['fields'])):
                raise AssertionError()
            if not (rec['direct_raw_equal_bytes'] == rec['length'] == 363):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif name in JSON_PROBES or name in (
                'json-variant-ends', 'json-parser-terminators', 'json-position-errors',
                'json-container-lookahead', 'json-primitive-visitors', 'json-string-visitors'):
            if not (w['dependency'] == rec['dependency'] == 'vendored-crates'):
                raise AssertionError()
            if not (w['start'] == rec['start'] and w['end'] == rec['end']):
                raise AssertionError()
            if not (rec['wrong_binding_mismatches'] > 0 and rec['source_corruptions'] == rec['length']):
                raise AssertionError()
            original = rec['source_sha256']
        elif name in ('tokio-runtime-cores', 'tokio-connect-drops'):
            if not (w['dependency'] == rec['dependency'] and w['start'] == rec['start']):
                raise AssertionError()
            if not (rec['status'] == 'upgrade' and rec['prior_sha256'] == w['source']['body_sha256']):
                raise AssertionError()
            if not (rec['builds'] and all(b['controls'] for b in rec['builds'])):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif name in ('tokio-scheduler', 'tokio-peer', 'tokio-cell', 'tokio-output',
                       'tokio-binding', 'tokio-owned', 'tokio-paired-tasks',
                       'tokio-channel-cleanup', 'tokio-channel-guards'):
            if not (w['dependency'] == rec['dependency'] and w['start'] == rec['start']):
                raise AssertionError()
            if not (rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']):
                raise AssertionError()
            if not (rec['builds'] and all(b['controls'] for b in rec['builds'])):
                raise AssertionError()
            original = rec['prior_sha256']
        elif name in ('tokio-harness', 'tokio-abort'):
            if not (w['dependency'] == rec['dependency'] == 'vendored-crates'):
                raise AssertionError()
            if not (rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']):
                raise AssertionError()
            if not (rec['builds'] and all('drop_abort_handle' in b['symbol'] and b['controls'] for b in rec['builds'])):
                raise AssertionError()
            original = rec['prior_sha256']
        elif indexmap or hashbrown:
            if not (rec['dependency'] == w['dependency'] == 'vendored-crates'):
                raise AssertionError()
            if not (w['label'].startswith('hashbrown ' if hashbrown else 'indexmap ') and rec['control_mismatches'] > 0):
                raise AssertionError()
            if not (rec['census_id'] == uid and rec['target_body_sha256'] == w['target_body_sha256']):
                raise AssertionError()
            original = rec['unlinked_sha256']
        elif name == 'l1map-entries':
            if not ('dependency' not in w and w['component'] == 'foundation'):
                raise AssertionError()
            if not (rec['prior'] and w['start'] == int(rec['start'], 16)):
                raise AssertionError()
            if not (rec['wrong_bindings'] and all(c['differences'] for c in rec['wrong_bindings'])):
                raise AssertionError()
            original = rec['source_sha256']
        elif name in ('tokio-runtime', 'tokio-worker', 'tokio-timer', 'rayon', 'sysinfo-threadpool'):
            if not (w['dependency'] == rec['dependency'] == 'rust-core'):
                raise AssertionError()
            if not (rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']):
                raise AssertionError()
            if not (rec['builds'] and all(b['controls'] for b in rec['builds'])):
                raise AssertionError()
            original = rec['prior_sha256']
        elif name in ('nested-drops', 'drop-layouts'):
            if not (w['dependency'] == 'rust-core' and w['start'] == rec['start']):
                raise AssertionError()
            original = rec['compiler_sha256']
        elif name == 'demangle-layout':
            if not (w['dependency'] == rec['dependency'] == 'rust-std'):
                raise AssertionError()
            if not ('rustc_demangle' in rec['source_symbol'] and rec['candidate_count'] == 1):
                raise AssertionError()
            if not (rec['wrong_binding_mismatches'] > 0 and all(rec['wrong_per_reference'])):
                raise AssertionError()
            original = rec['source_sha256']
        else:
            if not (w['dependency'] == rec['dependency'] and w['dependency'] in ('rust-alloc', 'rust-core')):
                raise AssertionError()
            if not (rec['wrong_binding_mismatches'] > 0):
                raise AssertionError()
            original = rec['source_sha256']
        offset, size = rec['offset'], rec['length']
        if not (size == w['end'] - w['start'] and 0 <= offset <= len(code) - size):
            raise AssertionError()
        if not (sha(code[offset:offset + size]) == rec['sha256'] == w['target_body_sha256']):
            raise AssertionError()
        if w['evidence'] == peers + 'comparison.json':
            if not (sysroot or name in ('tokio-connect-drops', 'tokio-peer', 'tokio-cell', 'tokio-runtime-cores', 'json-content', 'tokio-channel-guards')):
                raise AssertionError()
            if name == 'tokio-channel-guards':
                if not (w['source']['body_sha256'] == rec['previous']['sha256']):
                    raise AssertionError()
                if not (w['relocations'] is not None):
                    raise AssertionError()
            if previous is None:
                previous = json.loads((ROOT / peers / 'previous.json').read_bytes())
            index, = w['prior_candidate']['pointer']
            if not (previous[index]['id'] == uid and previous[index]['source']['body_sha256'] == original):
                raise AssertionError()
            if w['relocations'] is None:
                if not (w['source']['body_sha256'] == rec['sha256']):
                    raise AssertionError()
                continue
            w['prior_candidate'] = w.copy()
        else:
            if not (w['source']['body_sha256'] == original != w['target_body_sha256']):
                raise AssertionError()
            w['prior_candidate'] = {k: w[k] for k in ('source', 'relocations', 'evidence', 'source_kind', 'boundary_basis')}
        w.update(source=dict(path=archive, encoding='binary', offset=offset, length=size,
                             body_sha256=rec['sha256']), evidence=report, relocations=None,
                 source_kind=kind, boundary_basis='Complete source function and authenticated ELF FDE. ' + basis)
    if not (len(seen) == count):
        raise AssertionError()
    if name == 'btree-tracking-layouts':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 2190):
            raise AssertionError()
    if name == 'btree-splits':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 5684):
            raise AssertionError()
    if name == 'btree-strides':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 2469):
            raise AssertionError()
    if name == 'clap-error-methods':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 324):
            raise AssertionError()
    if name == 'clap-vendor-dispatch':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 154):
            raise AssertionError()
    if indexmap or hashbrown:
        placed = {'indexmap-drop': 26522, 'indexmap-cleanup': 12782, 'indexmap-wave4': 89}.get(name, expected_bytes)
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == placed):
            raise AssertionError()
    if name == 'clap-drop-runs':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 8455):
            raise AssertionError()
    if name == 'clap-core-dispatch':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 1477):
            raise AssertionError()
    if name == 'rayon':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 1232):
            raise AssertionError()
    if name == 'l1map-recursion-users':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 263):
            raise AssertionError()
    if name == 'rmp-encode':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 19163):
            raise AssertionError()
    if name == 'rmp-serializer':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 9411):
            raise AssertionError()
    if name == 'rmp-visitor-runs':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 2349):
            raise AssertionError()
    if name == 'rmp-visitor-peer':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 5807):
            raise AssertionError()
    if name == 'rmp-shared':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 1083):
            raise AssertionError()
    if name == 'demangle-layout':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 476):
            raise AssertionError()
    if name == 'tokio-timer':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 240):
            raise AssertionError()
    if name == 'sysroot-shared-bindings':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 350):
            raise AssertionError()
    if name == 'tokio-channel-cleanup':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 685):
            raise AssertionError()
    if name == 'tokio-worker':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 429):
            raise AssertionError()
    if name == 'tokio-runtime':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 361):
            raise AssertionError()
    if name == 'location-order':
        if not (sum(by_id[uid]['source']['length'] for uid in seen) == 8893):
            raise AssertionError()


def apply_sharded(root, index, merged, evidence):
    """Upgrade existing Wave-20 rows in place, preserving shard and inline order."""
    pending = {w['id']: w for w in merged}
    byte_progress.require(len(pending) == len(merged), 'Duplicate Wave-20 merge ID')
    updates = {}

    def place(rows):
        changed = False
        for i, row in enumerate(rows):
            uid = row['id']
            if not uid.startswith(W20_PREFIX):
                continue
            byte_progress.require(uid in pending, 'Unknown or repeated Wave-20 ID ' + uid)
            replacement = pending.pop(uid)
            byte_progress.require(all(row[k] == replacement[k] for k in
                                      ('target', 'start', 'end', 'target_body_sha256')),
                                  'Changed Wave-20 target ' + uid)
            if row != replacement:
                rows[i] = replacement
                changed = True
        return changed

    # Preflight all IDs and targets before modifying any file. Never write
    # the materialized windows back to the index alongside the shard list.
    for rel in index['shards']:
        path = root / rel
        byte_progress.require(path.resolve().parent == root / 'research/byte-windows'
                              and not path.is_symlink(), 'Unsafe shard path ' + rel)
        shard = json.loads(path.read_bytes(), object_pairs_hook=byte_progress.unique_object)
        if place(shard['windows']):
            updates[path] = serialize(shard)
    place(index.get('windows', []))
    byte_progress.require(not pending, 'Missing Wave-20 registrations')
    index['evidence_sha256'].update(evidence)
    updates[root / 'research/byte-windows.json'] = serialize(index)
    with tempfile.TemporaryDirectory(dir=root / 'research') as tmp:
        staged = {}
        for path, text in updates.items():
            if path.read_text() != text:
                staged[path] = Path(tmp) / str(len(staged))
                staged[path].write_text(text)
        for path, replacement in staged.items():
            replacement.replace(path)


def as_planned(registered, merged):
    """Undo later recorded changes so registered rows compare with the merge plan.

    RE-001-node115-function-owners moves (moved-windows.tsv) restore the planned owner,
    RE-002-node115-clap4-stand-in-labels prefixes are removed, RE-002-node115-std-surface-link
    label corrections (labels.json, by id and start) are reverted, and a later raw-equal placement
    that keeps the planned row as prior_candidate (same id, extent and target bytes) counts as it.
    """
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
    from moved import restore
    from packet_files import OWNER, previous

    def same_row(a, b):
        # The owner of a window can be corrected later; every other field is this plan's.
        return all(a.get(k) == b.get(k) for k in (a.keys() | b.keys()) - set(OWNER))

    clap = runpy.run_path(str(ROOT / 'research/work-items/RE-002-node115-clap4-stand-in-labels/relabel.py'))['PREFIX']
    labels = json.loads((ROOT / 'research/work-items/RE-002-node115-std-surface-link/labels.json').read_bytes())
    relabelled = {r['id']: r for r in labels['corrections']}
    plan_rows = {w['id']: w for w in merged}
    out = []
    for w in restore(registered):
        if w['label'].startswith(clap):
            w = dict(w, label=w['label'][len(clap):])
        fix = relabelled.get(w['id'])
        if fix and w['label'] == fix['label'] and w['start'] == int(fix['start'], 16):
            w = dict(w, label=fix['old_label'])
        row, older = plan_rows.get(w['id']), w
        # A later packet may own the window. Step back while the live row compares no worse with #115.
        while row is not None and not same_row(older, row) and 'evidence' in older.get('prior_candidate', {}):
            older = previous(older, w)
        if row is not None and same_row(older, row):
            w = row
        out.append(w)
    return out


def main(argv):
    registry = byte_progress.load_registry(ROOT)
    index = json.loads(REGISTRY.read_bytes(), object_pairs_hook=byte_progress.unique_object)
    baseline, merged, skipped, per_packet, evidence = plan(registry)
    doc = records_doc(merged, skipped, per_packet, evidence)
    text = json.dumps(doc, indent=1) + '\n'
    apply_placements(merged, evidence)
    if '--verify' in argv:
        if not ((HERE / 'records.json').read_text() == text):
            raise AssertionError('records.json differs from recomputation')
        registered = as_planned([w for w in registry['windows'] if w['id'].startswith(W20_PREFIX)], merged)
        if index.get('shards'):
            # The shard layout groups dependencies. records.json still pins merge order.
            registered.sort(key=lambda w: w['id'])
            merged.sort(key=lambda w: w['id'])
        else:
            if not (registry['windows'][:len(baseline)] == baseline):
                raise AssertionError('baseline windows not preserved in order')
        if not (registered == merged):
            raise AssertionError('registered Wave-20 windows differ from the merge plan')
        for path, digest in evidence.items():
            if not (registry['evidence_sha256'].get(path) == digest):
                raise AssertionError('unpinned evidence ' + path)
        print(f"VERIFY OK: {len(merged)} merged / {doc['totals']['merged_bytes']} B, "
              f"{len(skipped)} skipped / {doc['totals']['skipped_bytes']} B")
        return
    if '--apply' in argv:
        if index.get('shards'):
            apply_sharded(ROOT, index, merged, evidence)
        else:
            registry['windows'] = baseline + merged
            registry['evidence_sha256'].update(evidence)
            REGISTRY.write_text(serialize(registry))
    (HERE / 'records.json').write_text(text)
    for p in per_packet:
        print(json.dumps(p))
    print(json.dumps(doc['totals']))


if __name__ == '__main__':
    main(sys.argv[1:])
