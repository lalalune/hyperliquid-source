"""RE-001 #3914. The entire maintenance FDE, including its two inlined tree drops."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-agent-key-3be81e5'))
import check as key
from cleanup import compare, digest, m, require, routes, trees
from insertions import insertions

WINDOW_PREFIX = 'node115-i3914-agent-maintenance-'
START, SIZE = m.START, m.SIZE


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 31
            and bodies_sha == r['source_hash'] and r['text_sha256'] == trees.IMPLICIT, 'unverified caller')
    for sha in (bodies_sha, census_sha):
        require(isinstance(sha, str) and len(sha) == 64
                and all(c in '0123456789abcdef' for c in sha), 'sha256 format')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '3be7fc0', component='l1-shared', target='node115',
        label='Agent maintenance, pending removal and nonce sweep (0x3be7fc0)',
        start=START, end=START + SIZE, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=SIZE, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked .text FDEs, STT_FUNC and 31 checked .rela.text fields',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def control(path, expected):
    img = m.Image(path)
    fn, = [s for s in img.elf.get_section_by_name('.symtab').iter_symbols() if '8maintain17' in s.name]
    va = fn['st_value']
    require(fn['st_size'] == expected, 'control extent')
    frame = img.extent(va, expected)
    body = img.read(va, expected)
    return dict(va=va, size=expected, frame=frame, compiled_hex=body.hex(),
                text=digest(img.elf.get_section_by_name('.text').data()))


def verify(node, root):
    path = root / 'release/pending_prune'
    img = m.Image(path)
    record, body = m.analyse(node, path, exact_unwind=True)
    target = node.read(START, SIZE)
    fields = record['references']
    require(record['text_sha256'] == trees.IMPLICIT, 'link drift')
    require(all(r['target_offset'] == r['source_offset'] == r['offset'] for r in fields), 'field shift')
    require(all(r['type'] in (2, 4, 9) and r['width'] == 4 for r in fields), 'field type')
    metrics = compare(body, target, fields)
    require(metrics['relocation_qualified'] and metrics['non_relocation_bytes'] == 1560, 'body drift')
    left, right = record['target_fde'], record['source_fde']
    va = right['start']
    # Check the complete relocation inventory independently of the field masks.
    rels = img.elf.get_section_by_name('.rela.text')
    offsets = sorted(r['r_offset']-va for r in rels.iter_relocations() if va <= r['r_offset'] < va+SIZE)
    require(offsets == [r['offset'] for r in fields], 'field inventory')
    names = {r['offset']: r['target_va'] for r in fields}
    require(left['personality'] == 0x5cad7b0 and right['personality'] == next(
        s['st_value'] for s in img.elf.get_section_by_name('.symtab').iter_symbols()
        if s.name == 'rust_eh_personality'), 'personality')
    def frame_data(f):
        cie, fde = [bytes.fromhex(f[k + '_hex']) for k in ('cie', 'fde')]
        return cie[:19]+cie[23:], fde[:4]+fde[12:17]+fde[21:], f['lsda_hex']
    require(frame_data(left) == frame_data(right), 'unwind difference')
    paths = routes(target, START, left, names)
    require(paths == routes(body, va, right, names), 'landing pads')
    for data in (target, body):
        key.drains(key.decode(data), False)
    # Require a real body failure on every unmasked mutation and check the
    # destination on every field mutation, including the high displacement bytes.
    probes = [dict(r, target=r['target_va'], linked=r['source_va']) for r in fields]
    rejected = trees.controls(target, body, START, va, probes)
    for j, r in enumerate(fields):
        require(not compare(body, target, fields[:j]+fields[j+1:])['relocation_qualified'],
                'redundant displacement mask')
    explicit, implicit = control(root/'explicit', SIZE), control(root/'implicit', 1412)
    old = bytes.fromhex(explicit['compiled_hex'])
    require(explicit['text'] == trees.DEFER and sum(u == v for u, v in zip(target, old)) == 1358,
            'explicit control')
    key.drains(key.decode(old), True)
    helper, = [s for s in img.elf.get_section_by_name('.symtab').iter_symbols() if '5clean17' in s.name]
    require(helper['st_size'] == 123 and helper['st_value'] + 123 <= va, 'separate consumer')
    require(all(r['source_va'] != helper['st_value'] for r in fields), 'consumer called')
    joint, raw = insertions(node, root, record)
    record.update(start=START, end=START + SIZE, source_offset=0,
                  source_body_sha256=record["source_hash"], target_body_sha256=record["target_hash"])
    record.update(comparison=metrics, routes=paths, rejected_mutations=rejected,
                  rejected_missing_fields=len(fields), explicit=explicit, implicit=implicit,
                  consumer=helper['st_value'], insertions=joint, builds=2)
    record['relocations'] = record.pop('references')
    return record, body, raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('directory', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = m.Image(ROOT/'artifacts/node/115/hl-node')
    require(digest(node.data) == trees.SHA, 'target digest')
    call = node.read(0x2be4149, 6)
    require(call[:2] == bytes.fromhex('ff15') and m.dest(call, 0x2be4149, 2) == 0x64e7908
            and node.relative[0x64e7908] == START, 'caller')
    first, second = [verify(node, args.directory/d) for d in ('first', 'second')]
    require(first == second, 'build drift')
    record, body, raw = first
    doc = dict(target_sha256=trees.SHA, records=[record])
    for name, data in [('bodies.bin', body), ('trees.bin', raw),
                       ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'drift ' + name)
    print('node #115', trees.SHA, 'two builds .text', trees.IMPLICIT)
    print('explicit', record['explicit']['text'], '1358 / 1684 raw')
    print('implicit alone', record['implicit']['text'], record['implicit']['size'], 'bytes, extent mismatch')
    print(hex(START), hex(record['source_fde']['start']), record['comparison']['raw_equal_bytes'],
          '/', SIZE, 'raw, 1560 / 1560 outside', dict(Counter(r['type'] for r in record['relocations'])))
    print('CIE, CFA, LSDA and', len(record['routes']), 'routes agree')
    print('rejected', record['rejected_mutations'], 'body, reference and extent mutations,',
          record['rejected_missing_fields'], 'missing fields and', record['rejected'], 'edge controls')
    print('39 distinct helpers and loops', record['insertions']['union'])
    for row in record['iterator_mismatches']:
        print(hex(row['start']), row['raw_equal_bytes'], '/ 938 raw, unmatched')


if __name__ == '__main__':
    main()
