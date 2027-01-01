"""Static nested L1Map pretty serializers for RE-001, node #115."""
import argparse
import collections
import csv
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = 'node115-nested-map-pretty-'
# Reuse the MIT pair-sequence ELF reader, cargo build and individual operand checks.
spec = importlib.util.spec_from_file_location(
    'pair_probe', ROOT / 'research/work-items/RE-002-node115-json-l1map-pair-seq/compare.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
pair.HERE = HERE
sha, require = pair.digest, pair.require
from byte_progress import compare, load_registry

# Outer entry -> (row stride of the inner deque, inner call destination).
SITES = {
    0x45fc070: (16, 0x4618c50),
    0x45fc8b0: (112, 0x4604d40),
    0x45ff6b0: (112, 0x4605ea0),
    0x4616cb0: (48, 0x463dc00),
    0x50664e0: (48, 0x5004020),
}


def validate_inner(t, addr, windows):
    w = windows[addr]
    n = t.fde[addr] - addr
    target = t.read(addr, n)
    require(w['end'] == addr+n and w['dependency'] == 'vendored-crates'
            and 'collect_seq' in w['label'] and sha(target) == w['target_body_sha256'], 'inner extent')
    src = w['source']
    body = (ROOT / src['path']).read_bytes()[src['offset']:][:n]
    rel = w['relocations']
    fields = json.loads((ROOT / rel['path']).read_bytes())
    for key in rel['pointer']:
        fields = fields[key]
    require(sha(body) == src['body_sha256'] and
            compare(body, target, fields)['relocation_qualified'], 'inner body')
    return w['id']


def census(blob, meta):
    t = pair.Target()
    ledger = ROOT / 'research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    with ledger.open() as f:
        extents = {int(a, 16): int(b, 16) for a, b, n, l, i, attr in
                   list(csv.reader(f, delimiter='\t'))[1:] if not attr}
    windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    by_name = collections.defaultdict(list)

    def code(c):
        return blob[c['offset']:][:c['length']]

    for c in json.loads(meta)['bodies']:
        require(sha(code(c)) == c['sha256'], 'object digest')
        by_name[c['name']].append(c)
    records = []
    for start, (stride, inner) in SITES.items():
        end = t.fde[start]
        require(end == extents[start] and 0x3d05200 <= start < 0x508dce0, 'ledger vs FDE')
        target = t.read(start, end-start)
        candidates = []
        for group in by_name.values():
            for c in group:
                if not c['writer'] or 'L1Map<' not in c['name'] or c['length'] != len(target):
                    continue
                fields = pair.strip(c)
                score = compare(code(c), target, fields)
                if score['relocation_qualified']:
                    candidates.append((c, fields, score))
        require(len(candidates) == 1, 'ambiguous or missing outer writer')
        c, fields, score = candidates[0]
        bindings, bad = pair.bind(t, start, c, code, by_name, windows)
        calls = [b for b in bindings if '::collect_seq::<' in b['symbol']]
        require(len(calls) == 1 and int(calls[0]['va'], 16) == inner, 'inner edge')
        call = calls[0]
        inner_window = validate_inner(t, inner, windows)
        helper, = by_name[call['symbol']]
        inner_target = t.read(inner, t.fde[inner]-inner)
        diff = compare(code(helper), inner_target, pair.strip(helper))
        if stride == 112:
            # The nested writer matches, but this probe schedules two loads
            # differently inside its out-of-line callee. Check the independent
            # compiled inner window above and the row layout in both bodies.
            require(bad == [call] and 'W<13>' in call['symbol'], 'unexpected helper difference')
            changed = diff['non_relocation_difference_offsets']
            local = code(helper)
            require(len(changed) == 14 and local[768:776] == inner_target[777:785]
                    and local[776:785] == inner_target[768:777], 'unexpected load order')
            call['bound'] = 'independent inner comparison only'
            call['unmasked_differences_in_local_helper'] = changed
        else:
            require(not bad and diff['relocation_qualified'], 'callee binding')
        call['independent_window'] = inner_window
        require(len(bindings) == len(fields) == 24, 'relocation count')
        corrupt = bytes([target[0] ^ 1]) + target[1:]
        require(not compare(code(c), corrupt, fields)['relocation_qualified'], 'bit control')
        require(not any(r['offset'] <= 0 < r['offset']+r['width'] for r in fields), 'entry mask')
        records.append(dict(start=start, end=end, inner_stride=stride, body=c['name'],
                            source_offset=c['offset'], source_body_sha256=c['sha256'],
                            target_body_sha256=sha(target), comparison=score,
                            relocations=fields, bindings=bindings))
    return dict(work_item='RE-001', target_sha256=pair.SHA, records=records)


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + '/census.json', REL + '/bodies.bin'
    rows = []
    for i, r in enumerate(records):
        addr = r['start']
        require(r['end'] > addr, 'inverted range')
        # Retain independent evidence for copies already on main.
        if addr in {0x4616cb0, 0x50664e0}:
            continue
        rows.append(dict(id=WINDOW_PREFIX + format(addr, 'x'), start=addr, end=r['end'],
                         component='foundation', dependency='vendored-crates', target='node115',
                         dependency_identity='vendored-crates:serde_core',
                         label=f"serde_core 1.0.229 collect_seq over nested L1Map pairs, serde_json PrettyFormatter, inner stride {r['inner_stride']} (layout witnesses, {addr:#x})",
                         source_kind='rustc 1.95.0 object, nested map probe',
                         boundary_basis='Complete .text FDE from .eh_frame',
                         target_body_sha256=r['target_body_sha256'], evidence=ev,
                         source=dict(path=src, encoding='binary', offset=r['source_offset'],
                                     length=r['end']-addr, body_sha256=r['source_body_sha256']),
                         relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={ev: census_sha, src: bodies_sha})


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--build', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    paths = [HERE / name for name in ('bodies.bin', 'bodies.json', 'census.json')]
    if args.build:
        blob, meta = pair.build(args.build.resolve())
    else:
        require(not args.write, 'fresh build required')
        blob, meta = (p.read_bytes() for p in paths[:2])
    doc = census(blob, meta)
    for path, data in zip(paths, (blob, meta, (json.dumps(doc, indent=2)+'\n').encode())):
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
        print(sha(data), path.name)
    for r in doc['records']:
        print(hex(r['start']), {k: v for k, v in r['comparison'].items() if not isinstance(v, list)})
