"""Compare rustc drop glue with the #115 reply-body destructor 0x29f2e20. Static; runs no node code."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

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
DEALLOC = 0x64DF4A0
DROPS = {'Body': (0x29F2E20, 0x29F2EC7)}
DESTINATIONS = [DEALLOC] * 7
CALLER, CALLER_END, CALLS = 0x29698D0, 0x2969E48, 2
PATTERN = re.compile(r'_ZN4core3ptr\d+drop_in_place\$LT\$myinner\.\.(Body)\$GT\$17h')


def _strict_object_pairs_226_0334(pairs):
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

    def direct_calls(self, start, end, target):
        code = self.read(start, end - start)
        return sum(1 for i in range(len(code) - 4) if code[i] == 0xE8
                   and start + i + 5 + struct.unpack_from('<i', code, i + 1)[0] == target)


def build(target_dir, harness=None):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for pattern in ('my*', 'libmy*'):
        for old in (target_dir / 'release/deps').glob(pattern):
            old.unlink()
    for source in SOURCES:
        if source.endswith('.rs'):
            (HERE / source).touch()
    subprocess.run(BUILD, cwd=harness or HERE / 'harness', env=env, check=True)
    found = {}
    for path in sorted((target_dir / 'release/deps').glob('mybin-*.o')):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF':
            continue
        for names, code, rows in object_functions(raw):
            hits = sorted({m[1] for m in map(PATTERN.match, names) if m})
            if hits:
                body = (hits, bytes(code), [{'offset': o, 'kind': k, 'addend': a, 'width': 4} for o, k, a in rows])
                for hit in hits:
                    require(found.setdefault(hit, body) == body, 'local copies of the drop differ')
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
                        'symbol': f'drop_in_place<myinner::{name}>', 'source_offset': len(blob), 'target_sha256': sha(target),
                        'source_body_sha256': sha(code), 'relocations': relocations,
                        'comparison': {k: result[k] for k in
                                       ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'raw_equal',
                                        'relocation_qualified')}})
        blob += code
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    return {'work_item': HERE.name, 'component': 'info-api', 'target': {'path': NODE, 'sha256': SHA},
            'rustc': version, 'build': BUILD, 'bodies_sha256': sha(blob),
            'sources': {p: sha((HERE / p).read_bytes()) for p in SOURCES}, 'records': records}, blob


def control(node, target_dir):
    """Same harness with the rustc default codegen-unit merging (no codegen-units line)."""
    with tempfile.TemporaryDirectory() as tmp:
        harness = Path(tmp) / 'harness'
        shutil.copytree(HERE / 'harness', harness)
        toml = harness / 'Cargo.toml'
        text = toml.read_text()
        require(text.count('codegen-units = 16\n') == 1, 'one codegen-units line')
        toml.write_text(text.replace('codegen-units = 16\n', ''))
        found = build(target_dir, harness)
    start, end = DROPS['Body']
    _, code, relocations = found['Body']
    target = node.read(start, end - start)
    same = len(code) == len(target) and compare(code, target, relocations)['relocation_qualified']
    print(f'control (default codegen-unit merging): drop_in_place<myinner::Body> is {len(code)} B '
          f'against {end - start} B; matches outside relocations: {same}')
    return len(code), same


def check(doc, blob, node):
    require(doc['target'] == {'path': NODE, 'sha256': SHA}, 'target identity')
    require(sha(blob) == doc['bodies_sha256'], 'bodies digest')
    require(doc['sources'] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, 'source digests')
    require(node.direct_calls(CALLER, CALLER_END, DROPS['Body'][0]) == CALLS, 'two calls from the two-query reply')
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

    cases = {
        'target digest': edit(lambda d: d['target'].update(sha256='0' * 64)),
        'flipped body': (doc, flipped(0)),
        'rehashed instruction change': rehashed(),
        'dropped relocation': edit(lambda d: d['records'][0]['relocations'].pop()),
        'moved relocation': edit(lambda d: d['records'][0]['relocations'][0].update(offset=3)),
        'shortened extent': edit(lambda d: d['records'][0].update(end=d['records'][0]['end'] - 1)),
        'widened extent': edit(lambda d: d['records'][0].update(end=d['records'][0]['end'] + 1)),
        'changed source': edit(lambda d: d['sources'].update({SOURCES[-2]: '0' * 64})),
        'missing record': edit(lambda d: d['records'].pop()),
        'other target address': edit(lambda d: d['records'][0].update(start=0x29F21E0, end=0x29F2287)),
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
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--target-dir', type=Path, default=ROOT / 'work/target/info-api-reply-body-drop')
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / 'bodies.bin').write_bytes(bodies)
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
    doc = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    bodies = (HERE / 'bodies.bin').read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), 'rebuild differs from the record')
        print('rebuild: identical bodies and records')
    if args.control:
        require(control(node, args.target_dir) == (162, False), 'control build')
    if args.self_test:
        print(f'{controls(doc, bodies, node)} negative controls rejected')
    for r in doc['records']:
        print(f"{r['start']:#x}..{r['end']:#x} {r['symbol']}")
    rows = [r['comparison'] for r in doc['records']]
    print(f'PASS: {len(rows)} FDEs, {sum(r["bytes"] for r in rows)} B compared, '
          f'{sum(r["raw_equal_bytes"] for r in rows)} raw-equal, '
          f'{sum(r["relocation_bytes"] for r in rows)} relocation bytes, 0 other differences')


if __name__ == '__main__':
    main()
