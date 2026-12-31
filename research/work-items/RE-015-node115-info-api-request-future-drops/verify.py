"""Compare rustc drop glue with four #115 destructors of the boxed name-request futures. Static; runs no node code."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-002-node115-std-census')]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCES = ['harness/Cargo.lock', 'harness/Cargo.toml', *(
    f'harness/{name}' for crate, source in (('mybin', 'main'), ('myinner', 'lib'), ('mylib', 'lib'))
    for name in (f'{crate}/Cargo.toml', f'{crate}/src/{source}.rs'))]
BUILD = ['cargo', '+1.95.0', 'rustc', '-p', 'mybin', '--bin', 'mybin', '--release',
         '--offline', '--locked', '--', '-C', 'save-temps']
DEALLOC, UNWIND = 0x64DF4A0, 0x63F0A50
DROPS = {'by_name_a': (0x29E1040, 0x29E10EA), 'by_name_paged': (0x29E2D90, 0x29E2E3A),
         'name_a': (0x29EDD80, 0x29EDE46), 'name_paged': (0x29F1E70, 0x29F1F36)}
DESTINATIONS = [DEALLOC, DEALLOC, DEALLOC, UNWIND]
VTABLES = {0x6442E50: (0x29E1040, 72, 8), 0x6442E30: (0x29E1040, 72, 8), 0x6443450: (0x29E1040, 72, 8),
           0x6443410: (0x29E2D90, 80, 8),
           0x6441A48: (0x29EDD80, 72, 8), 0x6441A88: (0x29EDD80, 72, 8), 0x6441A68: (0x29EDD80, 72, 8),
           0x6441A28: (0x29F1E70, 72, 8)}
SYMBOLS = {'by_name_a': 'myinner::Handler::by_name_a', 'by_name_paged': 'myinner::Handler::by_name_paged',
           'name_a': 'mylib::Outer::name_a', 'name_paged': 'mylib::Outer::name_paged'}
POLLS = {0x6441A48: 0x2968810, 0x6441A88: 0x2968B40, 0x6441A68: 0x2968E70, 0x6441A28: 0x2968470}
PATTERN = re.compile(r'_ZN4core3ptr\d+drop_in_place\$LT\$(?:myinner\.\.Handler|mylib\.\.Outer)\.\.((?:by_)?name_\w+?)\$LT\$')


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, 'target digest')
        self.sections = sections(self.data)
        self.fdes = {r['start']: r['end'] for r in eh_frame_records(self.data)[1]}

    def read(self, va, size):
        row = next(s for s in self.sections if s['address'] and s['address'] <= va < s['address'] + s['size'])
        offset = row['offset'] + va - row['address']
        return self.data[offset:offset + size]

    def vtables(self):
        rela = next(s for s in self.sections if s['name'] == '.rela.dyn')
        pointers = {slot: addend for slot, _, addend in struct.iter_unpack(
            '<QQq', self.data[rela['offset']:rela['offset'] + rela['size']])}
        self.polls = {slot: pointers[slot + 24] for slot in POLLS}
        return {slot: (pointers[slot], *struct.unpack('<QQ', self.read(slot + 8, 16))) for slot in VTABLES}


def build(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for pattern in ('my*', 'libmy*'):
        for old in (target_dir / 'release/deps').glob(pattern):
            old.unlink()
    for source in SOURCES:
        if source.endswith('.rs'):
            (HERE / source).touch()
    subprocess.run(BUILD, cwd=HERE / 'harness', env=env, check=True)
    found = {}
    for path in sorted((target_dir / 'release/deps').glob('mybin-*.o')):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF':
            continue
        for names, code, rows in object_functions(raw):
            hits = sorted({m[1] for m in map(PATTERN.match, names) if m})
            if hits:
                require(not set(hits) & set(found), 'one drop body per future')
                body = (bytes(code), [{'offset': o, 'kind': k, 'addend': a, 'width': 4} for o, k, a in rows])
                for hit in hits:
                    found[hit] = (hits, *body)
    return found


def generate(node, target_dir):
    found = build(target_dir)
    records, blob = [], b''
    for name, (start, end) in sorted(DROPS.items(), key=lambda kv: kv[1][0]):
        require(name in found, f'{name} drop glue missing')
        merged, code, relocations = found[name]
        target = node.read(start, end - start)
        require(len(code) == len(target), f'{name} length {len(code)}')
        result = compare(code, target, relocations)
        require(result['relocation_qualified'], f'{name} bytes differ outside relocations')
        records.append({'id': f'node115-info-api-i3921-drop-{start:x}', 'start': start, 'end': end,
                        'symbol': f'drop_in_place<{SYMBOLS[name]}<()>::{{{{closure}}}}>',
                        'same_body_as': merged, 'source_offset': len(blob), 'target_sha256': sha(target),
                        'source_body_sha256': sha(code), 'relocations': relocations,
                        'comparison': {k: result[k] for k in
                                       ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'raw_equal',
                                        'relocation_qualified')}})
        blob += code
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    return {'work_item': HERE.name, 'component': 'info-api', 'target': {'path': NODE, 'sha256': SHA},
            'rustc': version, 'build': BUILD, 'bodies_sha256': sha(blob),
            'sources': {p: sha((HERE / p).read_bytes()) for p in SOURCES}, 'records': records}, blob


def check(doc, blob, node):
    require(doc['target'] == {'path': NODE, 'sha256': SHA}, 'target identity')
    require(sha(blob) == doc['bodies_sha256'], 'bodies digest')
    require(doc['sources'] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, 'source digests')
    require(node.vtables() == VTABLES, 'future vtables name these destructors')
    require(node.polls == POLLS, 'outer vtables poll the batch-4 wrappers')
    require([(r['start'], r['end']) for r in doc['records']] == sorted(DROPS.values()), 'claimed FDEs')
    offset = 0
    for row in doc['records']:
        start, end = row['start'], row['end']
        require(node.fdes.get(start) == end, 'FDE bounds')
        require(row['source_offset'] == offset, 'body offset')
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(sha(target) == row['target_sha256'] and sha(code) == row['source_body_sha256'], 'body digest')
        result = compare(code, target, row['relocations'])
        require(result['relocation_qualified'], 'bytes differ outside relocations')
        require(all(result[k] == v for k, v in row['comparison'].items()), 'recorded comparison')
        linked = [start + r['offset'] - r['addend'] + struct.unpack_from('<i', target, r['offset'])[0]
                  for r in row['relocations']]
        require(linked == DESTINATIONS, f'destinations {[hex(x) for x in linked]}')
    require(offset == len(blob), 'unclaimed bytes')


def controls(doc, blob, node):
    def flipped(position):
        return blob[:position] + bytes([blob[position] ^ 1]) + blob[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x05)
        bad['bodies_sha256'] = sha(data)
        bad['records'][0]['source_body_sha256'] = sha(data[:bad['records'][0]['end'] - bad['records'][0]['start']])
        return bad, data

    def exchange(d):
        a, b = d['records'][:2]
        a['start'], b['start'] = b['start'], a['start']
        a['end'], b['end'] = b['end'], a['end']

    cases = {
        'target digest': edit(lambda d: d['target'].update(sha256='0' * 64)),
        'flipped body': (doc, flipped(0)),
        'rehashed instruction change': rehashed(),
        'dropped relocation': edit(lambda d: d['records'][0]['relocations'].pop()),
        'moved relocation': edit(lambda d: d['records'][1]['relocations'][0].update(offset=3)),
        'shortened extent': edit(lambda d: d['records'][1].update(end=d['records'][1]['end'] - 1)),
        'changed source': edit(lambda d: d['sources'].update({SOURCES[-2]: '0' * 64})),
        'missing record': edit(lambda d: d['records'].pop()),
        'exchanged records': edit(exchange),
        'outer drop named by another vtable': edit(lambda d: d['records'][2].update(start=0x29F1E70, end=0x29F1F36)),
    }
    for name, (bad, data) in cases.items():
        try:
            check(bad, data, node)
        except ValueError:
            print('rejected:', name)
        else:
            raise SystemExit('negative control accepted: ' + name)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--target-dir', type=Path, default=ROOT / 'work/target/info-api-request-future-drops')
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / 'bodies.bin').write_bytes(bodies)
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
    doc = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    bodies = (HERE / 'bodies.bin').read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), 'rebuild differs from the record')
        print('rebuild: identical bodies and records')
    if args.self_test:
        print(f'{controls(doc, bodies, node)} negative controls rejected')
    for r in doc['records']:
        print(f"{r['start']:#x}..{r['end']:#x} {r['symbol']} (same body: {', '.join(r['same_body_as'])})")
    rows = [r['comparison'] for r in doc['records']]
    print(f'PASS: {len(rows)} FDEs, {sum(r["bytes"] for r in rows)} B compared, '
          f'{sum(r["raw_equal_bytes"] for r in rows)} raw-equal, '
          f'{sum(r["relocation_bytes"] for r in rows)} relocation bytes, 0 other differences')


if __name__ == '__main__':
    main()
