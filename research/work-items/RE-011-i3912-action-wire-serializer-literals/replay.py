"""#3912 action-wire: complete unmerged read-only literal sections of the RE-010-alt-action-serializers builds.

Method of RE-001-node115-rust-literal-rodata (its compare(), unchanged) over the 14 harness builds that build.sh
writes to <out>/b<key>. A compiled function must equal its registered window except zero-filled relocation fields;
the literal must be a whole relocation-free .rodata.* input section reached by a PC32 field of that function, equal
to node #115 without masks, unequal at a one-byte shift either way, and every one of three bit flips must be seen.
Sections that any registry file (both roots and all their shards, as overlaps.py reads them) already covers are left
out. Each section takes the component and dependency tag of its first matching consumer window.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIT = HERE.with_name('RE-001-node115-rust-literal-rodata')
sys.path.insert(0, str(LIT))
_spec = importlib.util.spec_from_file_location('node115_rust_literal_replay', LIT / 'replay.py')
lit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lit)
from dispatch import INDEX, bp, digest, require, scan  # noqa: E402

HARNESS = 'RE-010-alt-action-serializers/harness'
BUILDS = {k: HARNESS for k in ('u24', 'u3', 'u3-sep-inl', 'u16-inl', 'u4-sep', 'u15', 'u12', 'u6', 'u2',
                                'u7-inl', 'u5-inl', 'u4-inl', 'u2-inl', 'u3-sep')}
SUFFIX = 'aw-ser-literal'
REPORT = (HERE / 'records.json').relative_to(ROOT).as_posix()
SOURCE = (HERE / 'compiled.bin').relative_to(ROOT).as_posix()
lit.BUILDS, lit.REPORT, lit.SOURCE = BUILDS, REPORT, SOURCE


def registered(own):
    """Extents of every node115 code and data window outside this packet's own shards."""
    spans = []
    for root in ('research/byte-windows.json', 'research/data-windows.json'):
        index = json.loads((ROOT / root).read_bytes())
        for path in [root, *index.get('shards', [])]:
            if path in own:
                continue
            shard = json.loads((ROOT / path).read_bytes())
            for key in ('windows', 'data_windows'):
                for x in shard.get(key) or []:
                    if x.get('target') != 'node115':
                        continue
                    s = x.get('start', x.get('address'))
                    spans.append((s, x['end'] if 'end' in x else s + x['size']))
    return spans


def register(results, write):
    own = {f'research/data-windows/{o}-{SUFFIX}.json' for o in
           {('dep-' + r['dependency'] + '-' if r['dependency'] else 'fp-') + r['component'] for r, _ in results.values()}}
    spans = sorted(registered(own))
    import bisect
    starts = [s for s, _ in spans]
    def taken(a, n):
        i = bisect.bisect_right(starts, a + n - 1)
        return any(s < a + n and a < e for s, e in spans[max(0, i - 64):i])
    skipped = sorted(a for a, (_, body) in results.items() if taken(a, len(body)))
    results = {a: v for a, v in results.items() if a not in skipped}
    print('already registered by other evidence, left out:', len(skipped))
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        row = dict(id=f'node115-{SUFFIX}-{a:x}', target='node115', component=r['component'],
                   label='Rust literal for ' + r['consumer'], section='.rodata', address=a, size=n,
                   target_body_sha256=h,
                   source=dict(path=SOURCE, encoding='binary', offset=len(data), length=n, body_sha256=h),
                   source_kind='rustc 1.95.0 unmerged data',
                   boundary_basis='Complete relocation-free input section and PC32 reference',
                   evidence=REPORT, relocations=None)
        if r['dependency']:
            row['dependency'] = r['dependency']
        rows.append(row)
        data.extend(body)
    counts = Counter(r['consumer'] for r in records)
    stats = dict(bytes=len(data), sections=len(rows), consumers=len(counts), skipped_registered=len(skipped),
                 distinct_payloads=len({digest(b) for _, b in results.values()}),
                 components=dict(sorted(Counter(r['component'] + ('/' + r['dependency'] if r['dependency'] else '')
                                                for r in records).items())),
                 builds=dict(sorted(Counter(r['build'] for r in records).items())),
                 instructions=dict(sorted(Counter(r['op'] for r in records).items())))
    print('node #115', scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1, sort_keys=True) + '\n').encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index['targets']['node115']['sha256'] == scan.SHA256, 'target')
    shards = {}
    for row in rows:
        owner = 'fp-' + row['component']
        if 'dependency' in row:
            owner = 'dep-' + row['dependency'] + '-' + row['component']
        path = f'research/data-windows/{owner}-{SUFFIX}.json'
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard['data_windows'].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index['evidence_sha256'].update({SOURCE: digest(data), REPORT: digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(',', ':'), sort_keys=True) + '\n')
            if path not in index.setdefault('shards', []):
                index['shards'].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index['shards']
                    for path, shard in shards.items()), 'replay')
    print('All input bytes equal without masks. Both shifts and three bit flips per section rejected.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path, help='output directory of build.sh')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    register(lit.compare(args.out, True), args.register)
