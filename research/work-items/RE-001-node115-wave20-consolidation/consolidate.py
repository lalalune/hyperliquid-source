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
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REGISTRY = ROOT / 'research/byte-windows.json'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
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


def apply_placements(merged, evidence):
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
    place_packet(merged, evidence, 'tokio-peer', 53, 17495)
    place_packet(merged, evidence, 'tokio-cell', 25, 20701)
    place_packet(merged, evidence, 'tokio-runtime-cores', 12, 2048)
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
    place_references(merged, evidence, 'RE-002-node115-deps-wave-serde',
                     'Rust Serde and sysroot peer references',
                     'Complete .text FDE. Disjoint compiler matches predict PC32, PLT32 and GOTPCREL fields.',
                     (1995, 772615, 27),
                     ('128e7b3eb98ae2f9c8cebcafff714e5542fde011abe07e5c99ca625d143a0da8',
                      'be4e016186df1596093a3c2385c4c9cdc8ded7b835d598e90cdf147f8fe5a896',
                      '2a31f80213af61d7aaa6241248e43e69da48c4cf1f1f5674717817331a4f02c5'))


def place_references(merged, evidence, name, kind, basis, expected, digests):
    """Replay the Wave-20 subset, including references still open after placement."""
    packet = f'research/work-items/{name}/'
    report, previous, source = (packet + file for file in ('comparison.json', 'previous.json', 'placed.bin'))
    for path, digest in zip((report, previous, source), digests, strict=True):
        assert sha((ROOT / path).read_bytes()) == digest
        evidence[path] = digest
    by_id = {w['id']: w for w in merged}
    prior = json.loads((ROOT / previous).read_bytes())
    code = (ROOT / source).read_bytes()
    count = size = full = 0
    for i, r in enumerate(json.loads((ROOT / report).read_bytes())['records']):
        if not r['id'].startswith(W20_PREFIX):
            continue
        row = by_id[r['id']]
        assert row == prior[i] and r['prior_index'] == i
        assert all(row[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
        assert row['source']['body_sha256'] == r['unlinked_sha256']
        off, n = r['source_offset'], r['end'] - r['start']
        assert sha(code[off:off+n]) == r['source_body_sha256']
        assert (r['source_body_sha256'] == row['target_body_sha256']) == (not r['relocations'])
        row.update(source=dict(path=source, encoding='binary', offset=off, length=n,
                               body_sha256=r['source_body_sha256']),
                   source_kind=kind,
                   boundary_basis=basis,
                   evidence=report, prior_candidate=dict(path=previous, pointer=[i]),
                   relocations=dict(path=report, pointer=['records', i, 'relocations']) if r['relocations'] else None)
        count += 1
        size += n
        full += not r['relocations']
    assert (count, size, full) == expected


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
    assert doc['target_sha256'] == TARGET_SHA256
    if name == 'btree-splits':
        assert sha(raw) == '186ec13fe5543ce12f3f25ecef69bbab8c1f2dd8c304e3c60a4a83be7615f090'
        assert sha(code) == '11b74b76691fdfbed42cab7ef07a62b6284e9f37d6b98d2a7d182df5e264e354'
    elif name == 'hashbrown-reserve':
        assert sha(code) == '0fe148c76519cd722aae1bc6860321edbc6dca6666716c87e4dfe403469ec2b2'
    elif name == 'hashbrown-raw':
        assert sha(code) == '5d2a7d7f353f57ce3b51ce200286f15fcbdd31b865f61e6ca95f95e631b04e08'
    elif name == 'clap-vendor-dispatch':
        assert sha(code) == '0328f6dbb51a9e8c4e46f2d1e65c768f0b5ef65750ffa2e1a46a879445c273a0'
    elif name == 'indexmap-version':
        assert sha(code) == '6cdf71f19f32f0aa4a048f5270f6725cb65e8966ca2fe2be4f60dc27c87ce063'
    elif name == 'indexmap-wave4':
        assert sha(code) == '1bc2da58e3d4b221275a24ab5fcec90b2d540356e815f7f98c76fb629d7055be'
    elif name == 'indexmap-swap':
        assert sha(raw) == 'fa723d5e25e29f38ad14e62a33fdb50e1ae420860a68a21d1715647159f42bd4'
        assert sha(code) == '5f1790dd9402f5ad8591c6bc33c13abfc3bbf1a2808b16f471c1ca20cdb2bd80'
    elif name == 'indexmap-unique':
        assert sha(raw) == 'b9b3fcfe0f2d00020ed5db75c403acfe44f93a9f5be5c4ff0a698084123c421f'
        assert sha(code) == '72bb5823af68f18c305fd3655fa93f0abe5eb034301d1ddf4af8fcf09ca5953b'
    elif name == 'indexmap-insert':
        assert sha(raw) == '6eaaa260a333757a6c7d0b3321dc75c12b754407822e17436ae230d3f9b76034'
        assert sha(code) == '7bc893f1c1a41a107682096122e3a778f1854d1c3e512f71b73e4e6ed8de3279'
    elif name == 'tokio-scheduler':
        assert sha(raw) == 'a2a823408e94775c49d0fbbb20fb71c82db4d4c8db6f3914fa95c0e444460736'
        assert sha(code) == '01db1ae1f8dcaa3fb5c9e85956e15f4a4e6a5407b0eeeaca84dc8755d8e0fa72'
    elif name == 'indexmap-hash-calls':
        assert sha(raw) == '3dfbb7f69c1bb23ee3d1e68a77e4ff5a3ea2d5ba9ab67211a2ca5a8a1c632cc3'
        assert sha(code) == 'a385e719cd70467a4d34b58681405eea6ca45adfd13899642281f7a5bfe73a9d'
    elif name == 'tokio-runtime-cores':
        assert sha(raw) == 'eebc700c2b8b0bf2b21c2eaad29cb586a89e15b23f7278b6da8217b46a1d0b71'
        assert sha(code) == 'bad747298613aa25219464f6efffed374aad9a5547747064de1fc543a407da67'
    elif name == 'tokio-cell':
        assert sha(raw) == '16d4eded0023576c4262585fceef239676b729a48c475c4acde37e626fcc31d7'
        assert sha(code) == '4574458f975a4ebbe06921961fd6317a87140dc2ef984afea935b2d8cd66e0b9'
    elif name == 'tokio-peer':
        assert sha(raw) == 'a1ba8df4b43d364cb6fa40ec62341d65c825a05732ca3dd5293e438692b1a33e'
        assert sha(code) == '6c35454074c0d74360546c37e14e9d6d6960ccbad07cd06a5e3653f856ad0ab9'
    elif name == 'tokio-output':
        assert sha(raw) == '4afaa4cdcfdb7f61280600be70fce8473e670688449836fef2a2e03864b4218b'
        assert sha(code) == '29b0fec2ba249a731a7442f1a7b3c2a35567c3ddce2f517f1d4aaa4b8bc201f8'
    elif name == 'json-variant-ends':
        assert sha(raw) == '09ff1a52aae76a7c31399c0e91ce3b1c72fa0c9427c695b6d8859a7d1d974e03'
        assert sha(code) == 'f5eeacee4cc559d3aeee59073424586f06a880f568c77f98463a35d9ceb957cb'
    elif name == 'json-parser-terminators':
        assert sha(raw) == '9da573a57c8cba208da423b25853b32f82dc83dad7c95d4f35dc85cda3dd57f7'
        assert sha(code) == '76b2e5e871e6d2241ef55b0eb92694902345336e640360678b7a2068f0037958'
    elif name == 'tokio-binding':
        assert sha(raw) == 'f8565e4f385c9d4011402eed78709dd8a8d6bf84a728963f92bd8d21801a4cd3'
        assert sha(code) == '00e68d8d20248d4ac9e0473fd901a52159cac1c736c974f93de2fddfea0b08ec'
    elif name == 'tokio-owned':
        assert sha(raw) == 'e5a27a0ba75a0d89f1c107f8e0fe9f30a5403b4c221552e014cea0f44603c96d'
        assert sha(code) == 'b2e9d693a0c6a3b4d908e54f334b831a7b9098184c20bad6075d214f123fbbb5'
    elif name == 'tokio-paired-tasks':
        assert sha(raw) == '7c0548af908d1d1258d97cd8b464948111fa70274525909b8e1b10723ea23571'
        assert sha(code) == 'b6ee08f9f6ead1e405d63e68bf534cb17ab37315c575fed45eb34624f2060a43'
    elif name == 'json-position-errors':
        assert sha(raw) == 'ef75b1097ddcb1921844c77432cca9e1990d64a9c66a5e97b314cd5ca3b286e6'
        assert sha(code) == '6fcfdee9cc8b1f1ae9d34717102f22a49ee4e253da8ef59111318866ce554f56'
    elif name == 'tokio-channel-cleanup':
        assert sha(raw) == '204ac7ad10ee82c11c4cbfb30f2bc1b3c6a1e994bf2590cf87c25688770004f8'
        assert sha(code) == 'bde35178b592c8960ee5c08816345b499bb83c2d70a32910b2046b97490cef70'
    elif name == 'tokio-channel-guards':
        assert sha(raw) == '62d2841279c61baa9a0d9cf1ff31e579d0adb10836159acdb1b0228530f6f4bc'
        assert sha(code) == '06c235acb409c273d7bc0395fe54e83debda8eeae351cb77761affac06f244c3'
    elif name == 'json-container-lookahead':
        assert sha(raw) == '0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a'
        assert sha(code) == 'd2a5d679294f00f4748a92ac309ccdc90f904149a92c8924af7c2899b19b4a0c'
    elif name == 'json-primitive-visitors':
        assert sha(raw) == '5f9040c2726f1515ebb5638fb9c0340ba319bb2fe62d8184a44f71fd5d287ac9'
        assert sha(code) == '0e4f2b21ab448ca77d422ba4131850fef8086e1a09f7baeda640511f46149340'
    elif name == 'json-string-visitors':
        assert sha(raw) == '8b4a896a956986ed08cf4cf5b82370f7a326050f88cac11a3e87c4e5af83233a'
        assert sha(code) == '9a58bd3b6911aca2720cb1790028a30b9fd15fa67f0bca3becd62835b5df5be3'
    elif name == 'json-content':
        assert sha(raw) == 'b50674e750c1700bf9f1b82248381fec8632675ce77deafebabde98ceb793d26'
        assert sha(code) == '80f25e2e5b0bbeb378b9fb285e2796ba76b06fe91cda13052e93578c60eadecb'
    elif name == 'tokio-abort':
        assert sha(raw) == 'cbb6f2ec632095273201ce2875f24d192a1cdbe25c04425db63802c8625c284d'
        assert sha(code) == 'e3639993a7172563ac3f5616dc01978625b7d783c884d101ea0557a7df218cf0'
    elif name == 'tokio-harness':
        assert sha(raw) == '018811cc87f6ac7f4e1084a13b22f858e734e26096b601756af60fc46f0d3857'
        assert sha(code) == '087cfaf25bcd8f938dd4fc12dfca753d020db1d107a2c7df7456304fb2eeee30'
    elif name == 'indexmap-insert-cleanup':
        assert sha(raw) == 'c2cf35266705a0ffe4428991fd524cbb46d72a0eed03842ff3bb98af811555e5'
        assert sha(code) == '3766851838a0b58a5412485f4d3ce8fae5a30ac522ba8ac662cc4159d3f966a7'
    elif name == 'indexmap-unique-payload':
        assert sha(raw) == 'd17b1a670af2d8382b59b0bc76a906dfc337f303800598ba603489075eeb9ca3'
        assert sha(code) == '00ca91066e86e0b71c71901145e423bd9c5f2e3b4eeaebee45b22ab39d89842e'
    elif name == 'indexmap-unique-return':
        assert sha(raw) == '2fa8b0b0d662e328753e0cea078620bf0fccb7d98ab4988e623908b850200c9f'
        assert sha(code) == '481285257a32723b169687969d60ace2417a8911eb1b81391ac65f918ff7c824'
    elif name == 'indexmap-vector-alias':
        assert sha(raw) == '8280e5b4ce239acfcd0aaf0d4c7d0c5735da23b571065d1a6e2bd19e926bcfde'
        assert sha(code) == '0ba5de161af2a51dae27240cda11c20871a895927cd6a9d7c6fa24b16178a01c'
    elif name == 'indexmap-recursive':
        assert sha(raw) == '49f217d7e7c608f1e5268313dc7574ac06f407d75338a9af8b49822a65d2de41'
        assert sha(code) == '0cb35be4f53a010050ab34c88ffde11a65524f28523a07c15fe89237e22b9e33'
    elif name == 'indexmap-sibling':
        assert sha(raw) == 'bdbc65c8c41c4fa5062b5275f502ea879f62190158674dc65ec6a09c7ed1e216'
        assert sha(code) == '8eaa737a27783a75f7919fc218557a7be76c5e44eb3ebbc2c00cb82f0ebf6b27'
    elif name == 'indexmap-insert-twins':
        assert sha(raw) == '635d045bf890c3eab4e81450783f578c56991ef05c35c3b22949b171d050cb97'
        assert sha(code) == 'a9c3ba4e764cd6e912b5369a3cb4579742001ffda9a0e810ee3827b6313f3a0b'
    elif name == 'sysinfo-threadpool':
        assert sha(raw) == '96b5b4327e139ed98b04a87e39aec0006f42dcd10fc2c53b582023876db294af'
        assert sha(code) == 'c295bd08696dfcf98e116333601c21421f42fc3fd1a92aa6d628351ee8610ce1'
    elif name == 'serde-json-zmij':
        assert sha(raw) == 'd938635238a6aa1347e61e03c6096d6cb9279d19a9184f912a7930cdbcf98dd6'
        assert sha(code) == '96f43740a0af9014f6627be15781d376684a35b13977e42b1490af72072fc343'
    elif name == 'indexmap-nested':
        assert sha(code) == 'f389f26bf097f02dc7ae1796b2d35c3679232173dc764ad39067e743d002d742'
    elif name == 'indexmap-key':
        assert sha(code) == '13e3881eef78ff9a284f9b40fa3803e1d0f3f9dd69da8d8257650a596d0218e1'
    elif name == 'clap-error-methods':
        assert sha(code) == '45573c3e3d445b57942ab1f7b6ec8e5c0a6b357800d2fe56a361032d04f3ee4a'
    elif name == 'indexmap-secondary':
        assert sha(code) == '2d3447ed0d6c08fc8290270a757fd8a841c850a973723254c973b22ebae9686c'
    elif name == 'clap-drop-runs':
        assert sha(code) == '3c486a767b3e78cac086f3984c2368171d15bc440c7ad9598988f0d072c14e2b'
    elif name == 'indexmap-drop-family':
        assert sha(code) == '9255f7c0a6ca27675e2d1911c9551fb733008644986eafca775f94c91453a140'
    elif name == 'indexmap-stride':
        assert sha(code) == 'c6f29027ab88e7bec0bbd8f6007e459549c8fe046eb60f9617e1b4e689eb41fa'
    elif name == 'indexmap-parent':
        assert sha(code) == '31635133c5c365da9797d50b5805af10f3d825a937cfacbf3500abdb9a513bed'
    elif name == 'indexmap-drop':
        assert sha(code) == '3d8f1bea473aa39fb11263f71582c8496483632788380e82df83a2f93bb0ba5f'
    elif name == 'indexmap-cleanup':
        assert sha(code) == 'b3cd2215f915fd88cec2f73a70c8628a3dcbf46175989ca3a7039019c7a2def8'
    elif name == 'drop-layouts':
        assert sha(code) == '16a50f7c26de9cbdd2a97700ca8b58d3fb13de8d17152a574072b7187a0cc415'
    elif name == 'nested-drops':
        assert sha(code) == 'a3a862ddae8111ecdd6a0a3239e77adef518e704ac8c317357ff7e679e02b867'
    elif name == 'rmp-encode':
        # The mixed encoder archive also contains pre-Wave-20 and new FDEs.
        assert sha(code) == 'a42883f07295ea15c559b7c35269bf519b1796472a69b75de126487b7dffe2b3'
    elif name == 'rmp-serializer':
        assert sha(code) == 'b17e333464b701115a3d930019a73649b50ef850b520b09390dd7c9c6aedebc8'
    elif name == 'rmp-visitor-runs':
        assert sha(code) == '187f6e0eacba3a304cf247600958c17a183f0133497a093c59f99a5483f55f60'
    elif name == 'rmp-visitor-peer':
        assert sha(code) == 'cb8d1ce5716fec6318023fb00e41096161f5d26bfdccdfc10e40355deac760bf'
    elif name == 'serde-json-callers':
        assert sha(raw) == '4ed18ae6ec63bb23f58deaad10bfae1828a76e30cdc78ab7806977e51cb38b52'
        assert sha(code) == '441b95bc6feb4e18360a2bdbc134dddce8cc2b40bb89771798f100fef99af04f'
    elif name == 'rmp-shared':
        assert sha(code) == '3dc15225daabd970e23c82b62c50d29e2364111df75e80115976d542e5b5b4e4'
    elif name in ('tokio-runtime', 'tokio-worker', 'tokio-timer', 'rayon'):
        assert sha(code) == doc['code_sha256']
    else:
        assert sha(code) == doc['linked_sha256']
    assert len(code) == expected_bytes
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
            assert rec['source_body_sha256'] == rec['target_sha256'] and len(rec['fields']) == 2
            rec = dict(rec, offset=rec['source_offset'], length=rec['end']-rec['start'],
                       sha256=rec['target_sha256'])
        else:
            uid = rec['id']
        if name == 'indexmap-wave4' and uid.startswith('node115-w4-thinlto-vendored-crates-'):
            continue
        if indexmap or hashbrown:
            # Retain trials in their archives without registering them as placements.
            assert uid.startswith('node115-w20-vendored-deps-')
            assert rec['fields'] and all(f['basis'] in ('direct', 'trial') for f in rec['fields'])
            direct = all(f['basis'] == 'direct' for f in rec['fields'])
            assert direct == (rec['direct_raw_equal_bytes'] == rec['length'])
            if not direct:
                continue
        assert uid not in seen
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
            assert uid.startswith('node115-w20-rmp-serde-a-')
        elif name == 'l1map-entries':
            assert uid.startswith('node115-w20-fp-base-node-forks-foundation-')
        elif name in ('mono', 'deque', 'location-order', 'l1map-recursion-users',
                       'l1map-queue-users', 'l1map-queue-aliases', 'btree-strides', 'btree-splits',
                       'btree-tracking-layouts'):
            assert uid.startswith('node115-w20-sysroot-mono-')
        elif name in ('enum', 'enum-pair', 'vec-cleanup', 'drop-loop', 'deque-cleanup',
                       'iterator-owner', 'clone-growth', 'tokio-runtime', 'tokio-worker',
                       'tokio-timer', 'sysroot-shared-bindings', 'demangle-layout', 'rayon', 'sysinfo-threadpool'):
            assert uid.startswith('node115-w20-unattributed-b-')
        elif name in ('clap-core-dispatch', 'clap-drop-runs', 'clap-vendor-dispatch', 'clap-error-methods'):
            assert uid.startswith('node115-w20-unattributed-a-') and rec['dependency'] == 'rust-core'
        elif name in ('serde-json-callers', 'serde-json-zmij'):
            assert uid.startswith(('node115-w20-serde-json-a-', 'node115-w20-serde-json-b-'))
            assert rec['census_id'] == 'node115-w20-serde-json-b-' + uid.rsplit('-', 1)[1]
        elif name == 'indexmap-hash-calls':
            assert uid == rec['census_id'] == 'node115-w20-unattributed-a-2b6e540'
        elif name == 'tokio-scheduler':
            assert uid in {'node115-w20-vendored-deps-5ce2260', 'node115-w20-unattributed-b-5cf3350',
                           'node115-w20-unattributed-b-5cf79d0', 'node115-w20-unattributed-b-5cf88d0'}
        elif name in ('tokio-peer', 'tokio-cell', 'tokio-runtime-cores'):
            assert uid.startswith(('node115-w20-vendored-deps-', 'node115-w20-unattributed-a-'))
        elif name == 'json-variant-ends':
            assert uid.startswith('node115-w20-serde-json-b-')
        elif name in ('tokio-channel-cleanup', 'tokio-channel-guards'):
            assert uid.startswith('node115-w20-unattributed-a-')
        elif name in ('json-container-lookahead', 'json-string-visitors'):
            assert uid.startswith('node115-w20-serde-json-a-')
        elif name == 'json-primitive-visitors':
            assert uid.startswith(('node115-w20-serde-json-a-', 'node115-w20-serde-json-b-'))
        elif name == 'json-position-errors':
            assert uid == 'node115-w20-serde-json-b-2cf8390'
        elif name == 'json-parser-terminators':
            assert uid.startswith('node115-w20-serde-json-a-')
        elif name in ('tokio-output', 'tokio-binding', 'tokio-owned', 'tokio-paired-tasks'):
            assert uid.startswith('node115-w20-vendored-deps-')
        elif name == 'json-content':
            assert uid in ('node115-w20-unattributed-b-5c4e660', 'node115-w20-unattributed-b-5c4e900')
        elif name == 'tokio-abort':
            assert uid.startswith('node115-w20-vendored-deps-') and rec['length'] == 58
        elif name == 'tokio-harness':
            assert uid == 'node115-w20-vendored-deps-5ce13c0' and rec['length'] == 58
        elif not (indexmap or hashbrown):
            assert uid.startswith(('node115-w20-unattributed-a-', 'node115-w20-unattributed-b-'))
        seen.add(uid)
        w = by_id[uid]
        if name in ('rmp-encode', 'rmp-serializer', 'rmp-shared', 'rmp-visitor-peer', 'rmp-visitor-runs'):
            label = 'rmp (0.8.14) ' if name == 'rmp-encode' else 'rmp-serde (1.3.0) '
            if name == 'rmp-visitor-runs':
                label = 'serde_core (1.0.229) '
                assert rec['group'] == 'prior' and len(rec['fields']) == 5 and rec['proof']
            if name == 'rmp-visitor-peer':
                label = 'serde_core (1.0.229) '
                assert rec['group'] == 'prior' and len(rec['fields']) == 5 and rec['anchor'] != w['start']
            assert w['dependency'] == 'vendored-crates' and w['label'].startswith(label)
            assert rec['control_mismatches'] > 0
            original = rec['unlinked_sha256']
        elif name == 'btree-splits':
            assert w['dependency'] == rec['dependency'] == 'rust-alloc'
            assert 'insert_recursing' in w['label'] and rec['control_mismatches'] > 0
            assert rec['target_body_sha256'] == w['target_body_sha256']
            original = rec['unlinked_sha256']
        elif name in ('serde-json-callers', 'serde-json-zmij'):
            assert w['dependency'] == rec['dependency'] == 'vendored-crates'
            assert rec['control_mismatches'] > 0 and rec['target_body_sha256'] == w['target_body_sha256']
            original = rec['unlinked_sha256']
        elif name == 'indexmap-hash-calls':
            assert w['dependency'] == rec['dependency'] == 'vendored-crates'
            assert rec['control_mismatches'] > 0 and rec['target_body_sha256'] == w['target_body_sha256']
            assert rec['fields'] and all(f['basis'] == 'direct' for f in rec['fields'])
            assert rec['direct_raw_equal_bytes'] == rec['length'] == 363
            original = rec['unlinked_sha256']
        elif name in ('json-variant-ends', 'json-parser-terminators', 'json-position-errors',
                       'json-container-lookahead', 'json-primitive-visitors', 'json-string-visitors'):
            assert w['dependency'] == rec['dependency'] == 'vendored-crates'
            assert w['start'] == rec['start'] and w['end'] == rec['end']
            assert rec['wrong_binding_mismatches'] > 0 and rec['source_corruptions'] == rec['length']
            original = rec['source_sha256']
        elif name == 'tokio-runtime-cores':
            assert w['dependency'] == rec['dependency'] and w['start'] == rec['start']
            assert rec['status'] == 'upgrade' and rec['prior_sha256'] == w['source']['body_sha256']
            assert rec['builds'] and all(b['controls'] for b in rec['builds'])
            original = rec['unlinked_sha256']
        elif name in ('tokio-scheduler', 'tokio-peer', 'tokio-cell', 'tokio-output',
                       'tokio-binding', 'tokio-owned', 'tokio-paired-tasks',
                       'tokio-channel-cleanup', 'tokio-channel-guards'):
            assert w['dependency'] == rec['dependency'] and w['start'] == rec['start']
            assert rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']
            assert rec['builds'] and all(b['controls'] for b in rec['builds'])
            original = rec['prior_sha256']
        elif name in ('tokio-harness', 'tokio-abort'):
            assert w['dependency'] == rec['dependency'] == 'vendored-crates'
            assert rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']
            assert rec['builds'] and all('drop_abort_handle' in b['symbol'] and b['controls'] for b in rec['builds'])
            original = rec['prior_sha256']
        elif indexmap or hashbrown:
            assert rec['dependency'] == w['dependency'] == 'vendored-crates'
            assert w['label'].startswith('hashbrown ' if hashbrown else 'indexmap ') and rec['control_mismatches'] > 0
            assert rec['census_id'] == uid and rec['target_body_sha256'] == w['target_body_sha256']
            original = rec['unlinked_sha256']
        elif name == 'l1map-entries':
            assert 'dependency' not in w and w['component'] == 'foundation'
            assert rec['prior'] and w['start'] == int(rec['start'], 16)
            assert rec['wrong_bindings'] and all(c['differences'] for c in rec['wrong_bindings'])
            original = rec['source_sha256']
        elif name in ('tokio-runtime', 'tokio-worker', 'tokio-timer', 'rayon', 'sysinfo-threadpool'):
            assert w['dependency'] == rec['dependency'] == 'rust-core'
            assert rec['status'] == 'upgrade' and rec['prior_sha256'] == rec['unlinked_sha256']
            assert rec['builds'] and all(b['controls'] for b in rec['builds'])
            original = rec['prior_sha256']
        elif name in ('nested-drops', 'drop-layouts'):
            assert w['dependency'] == 'rust-core' and w['start'] == rec['start']
            original = rec['compiler_sha256']
        elif name == 'demangle-layout':
            assert w['dependency'] == rec['dependency'] == 'rust-std'
            assert 'rustc_demangle' in rec['source_symbol'] and rec['candidate_count'] == 1
            assert rec['wrong_binding_mismatches'] > 0 and all(rec['wrong_per_reference'])
            original = rec['source_sha256']
        else:
            assert w['dependency'] == rec['dependency'] and w['dependency'] in ('rust-alloc', 'rust-core')
            assert rec['wrong_binding_mismatches'] > 0
            original = rec['source_sha256']
        offset, size = rec['offset'], rec['length']
        assert size == w['end'] - w['start'] and 0 <= offset <= len(code) - size
        assert sha(code[offset:offset + size]) == rec['sha256'] == w['target_body_sha256']
        if w['evidence'] == peers + 'comparison.json':
            assert name in ('tokio-peer', 'tokio-cell', 'tokio-runtime-cores', 'json-content', 'tokio-channel-guards')
            if name == 'tokio-channel-guards':
                assert w['source']['body_sha256'] == rec['previous']['sha256']
                assert w['relocations'] is not None
            if previous is None:
                previous = json.loads((ROOT / peers / 'previous.json').read_bytes())
            index, = w['prior_candidate']['pointer']
            assert previous[index]['id'] == uid and previous[index]['source']['body_sha256'] == original
            if w['relocations'] is None:
                assert w['source']['body_sha256'] == rec['sha256']
                continue
            w['prior_candidate'] = w.copy()
        else:
            assert w['source']['body_sha256'] == original != w['target_body_sha256']
            w['prior_candidate'] = {k: w[k] for k in ('source', 'relocations', 'evidence', 'source_kind', 'boundary_basis')}
        w.update(source=dict(path=archive, encoding='binary', offset=offset, length=size,
                             body_sha256=rec['sha256']), evidence=report, relocations=None,
                 source_kind=kind, boundary_basis='Complete source function and authenticated ELF FDE. ' + basis)
    assert len(seen) == count
    if name == 'btree-tracking-layouts':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 2190
    if name == 'btree-splits':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 5684
    if name == 'btree-strides':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 2469
    if name == 'clap-error-methods':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 324
    if name == 'clap-vendor-dispatch':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 154
    if indexmap or hashbrown:
        placed = {'indexmap-drop': 26522, 'indexmap-cleanup': 12782, 'indexmap-wave4': 89}.get(name, expected_bytes)
        assert sum(by_id[uid]['source']['length'] for uid in seen) == placed
    if name == 'clap-drop-runs':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 8455
    if name == 'clap-core-dispatch':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 1477
    if name == 'rayon':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 1232
    if name == 'l1map-recursion-users':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 263
    if name == 'rmp-encode':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 19163
    if name == 'rmp-serializer':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 9411
    if name == 'rmp-visitor-runs':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 2349
    if name == 'rmp-visitor-peer':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 5807
    if name == 'rmp-shared':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 1083
    if name == 'demangle-layout':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 476
    if name == 'tokio-timer':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 240
    if name == 'sysroot-shared-bindings':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 350
    if name == 'tokio-channel-cleanup':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 685
    if name == 'tokio-worker':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 429
    if name == 'tokio-runtime':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 361
    if name == 'location-order':
        assert sum(by_id[uid]['source']['length'] for uid in seen) == 8893


def main(argv):
    raw = json.loads(REGISTRY.read_text())
    registry = load_registry(ROOT) if raw.get('shards') else raw
    baseline, merged, skipped, per_packet, evidence = plan(registry)
    doc = records_doc(merged, skipped, per_packet, evidence)
    text = json.dumps(doc, indent=1) + '\n'
    apply_placements(merged, evidence)
    if '--verify' in argv:
        assert (HERE / 'records.json').read_text() == text, 'records.json differs from recomputation'
        registered = sorted((w for w in registry['windows'] if w['id'].startswith(W20_PREFIX)), key=lambda w: w['id'])
        assert registered == sorted(merged, key=lambda w: w['id']), 'registered Wave-20 windows differ from the merge plan'
        for path, digest in evidence.items():
            assert registry['evidence_sha256'].get(path) == digest, 'unpinned evidence ' + path
        print(f"VERIFY OK: {len(merged)} merged / {doc['totals']['merged_bytes']} B, "
              f"{len(skipped)} skipped / {doc['totals']['skipped_bytes']} B")
        return
    (HERE / 'records.json').write_text(text)
    if '--apply' in argv:
        assert not raw.get('shards'), '--apply predates the sharded registry'
        registry['windows'] = baseline + merged
        registry['evidence_sha256'].update(evidence)
        REGISTRY.write_text(serialize(registry))
    for p in per_packet:
        print(json.dumps(p))
    print(json.dumps(doc['totals']))


if __name__ == '__main__':
    main(sys.argv[1:])
