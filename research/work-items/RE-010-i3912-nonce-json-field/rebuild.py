#!/usr/bin/env python3
"""Build/replay the bounded nonce-field negative candidate; never execute the node."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import digest, require  # noqa: E402
spec = importlib.util.spec_from_file_location(
    'action_rebuild', ROOT / 'research/work-items/RE-010-alt-action-serializers/rebuild.py')
action_rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(action_rebuild)
Image = action_rebuild.Image
read_object = action_rebuild.read_object

START, END = 0x4718d40, 0x4718e01
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 'x86_64-unknown-linux-gnu'
TARGET_FIELDS = [
    (23, 2, 'literal', 0x7da3d2, 'nonce'),
    (33, 4, 'call', 0x4713ba0, 'SerializeMap::serialize_key'),
    (91, 4, 'call', 0x43cdf40, 'Serializer::serialize_u64'),
    (132, 9, 'got', 0x64e0b08, 'Error::syntax -> 0x5c54800'),
    (141, 2, 'literal', 0x7db8e6, 'internal error: entered unreachable code'),
    (148, 2, 'location', 0x6493ad0, 'location filename pointer -> 0x449ad3'),
    (159, 9, 'got', 0x64df730, 'core::panicking::panic -> 0x1680e60'),
    (183, 4, 'call', 0x43bd910, 'RawVecInner::reserve'),
]
CANDIDATE_FIELDS = [(21, 2), (31, 4), (86, 4), (122, 9), (137, 2), (144, 2), (155, 9), (179, 4)]
PANIC = b'internal error: entered unreachable code'


def field(offset, kind):
    return {'offset': offset, 'width': 4, 'kind': kind, 'addend': -4}


def resolved(image, address, size):
    return image.at(address, size)


def data_relocations():
    output = subprocess.check_output(['readelf', '-rW', str(NODE)], text=True)
    wanted = {0x6493ad0, 0x64df730, 0x64e0b08}
    result = {}
    for line in output.splitlines():
        columns = line.split()
        if len(columns) >= 4 and columns[0].startswith('000000000'):
            address = int(columns[0], 16)
            if address in wanted:
                require(columns[2] == 'R_X86_64_RELATIVE', f'unexpected data relocation at {address:#x}')
                result[address] = (int(columns[3], 16), line)
    require(result.keys() == wanted, 'missing target data relocation')
    return result


def target_record(image):
    require(image.ends.get(START) == END, 'target is not the exact FDE 0x4718d40..0x4718e01')
    body = image.body(START)
    require(len(body) == 193, 'target body length')
    dynamic = data_relocations()
    relocations = []
    for offset, kind, role, address, label in TARGET_FIELDS:
        require(image.operand(START, offset) == address, f'target referent at {offset}')
        if offset == 23:
            require(resolved(image, address, 5) == b'nonce', 'target nonce literal')
        elif offset == 132:
            require(dynamic[address][0] == 0x5c54800 and resolved(image, address, 8) == bytes(8), 'syntax GOT')
        elif offset == 141:
            require(resolved(image, address, 40) == PANIC, 'target panic literal')
        elif offset == 148:
            require(dynamic[address][0] == 0x449ad3 and resolved(image, address, 8) == bytes(8), 'location data')
        elif offset == 159:
            require(dynamic[address][0] == 0x1680e60 and resolved(image, address, 8) == bytes(8), 'panic GOT')
        relocations.append({**field(offset, kind), 'role': role, 'target_address': address, 'referent': label})
    return body, relocations


def candidate_functions(build):
    found = []
    for path in sorted(build.glob(f'{TRIPLE}/release/deps/*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        functions, shared = read_object(path)
        for name, body, fields in functions:
            if 'serialize_nonce_field' not in name:
                continue
            linked = [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w)
                      for f, w in fields]
            found.append((path, name, body, linked))
    require(len(found) == 1, f'expected one nonce helper, found {len(found)}')
    return found[0]


def candidate_record(path, name, body, linked):
    require(len(body) == 189, 'closest candidate must remain 189 bytes')
    require([(f['offset'], f['kind']) for f, _ in linked] == CANDIDATE_FIELDS,
            'candidate relocation fields shifted')
    require(all(f['width'] == 4 and f['addend'] == -4 for f, _ in linked), 'candidate relocation form')
    require(linked[0][1] == ('bytes', b'nonce'.hex()), 'candidate wrong nonce literal')
    require('SerializeMap' in linked[1][1][1] and 'serialize_key' in linked[1][1][1],
            'candidate wrong key callee')
    require('serialize_u64' in linked[2][1][1], 'candidate wrong u64 callee')
    require('Error' in linked[3][1][1] and 'syntax' in linked[3][1][1], 'candidate wrong syntax callee')
    require(linked[4][1] == ('bytes', PANIC.hex()), 'candidate wrong panic literal')
    require(linked[5][1][0] == 'data', 'candidate location data')
    require('panicking' in linked[6][1][1] and 'panic' in linked[6][1][1], 'candidate wrong panic callee')
    require('reserve' in linked[7][1][1], 'candidate wrong reserve callee')
    rows = [{**f, 'referent': w} for f, w in linked]
    return {
        'symbol': name,
        'length': len(body),
        'body_sha256': digest(body),
        'relocation_bytes': 32,
        'non_relocation_bytes': len(body) - 32,
        'relocations': rows,
        'object_basename': path.name,
    }


def record(image, path, name, body, linked):
    target, target_fields = target_record(image)
    candidate = candidate_record(path, name, body, linked)
    return target, body, {
        'schema_version': 1,
        'status': 'unmatched-negative-evidence',
        'comparison_mode': 'extent-mismatch',
        'target': {
            'node_sha256': SHA, 'start': START, 'end': END, 'length': len(target),
            'body_sha256': digest(target), 'relocation_bytes': 32,
            'non_relocation_bytes': len(target) - 32, 'relocations': target_fields,
        },
        'candidate': candidate,
        'aligned_byte_metrics': None,
        'aligned_byte_metrics_omitted': 'Complete extents differ (193 versus 189); no truncation, padding, registration, or gate credit.',
    }


def reject(callback, label):
    try:
        callback()
    except (ValueError, AssertionError):
        return label
    raise AssertionError(f'corruption control was accepted: {label}')


def controls(image, path, name, body, linked):
    changed = bytearray(NODE.read_bytes())
    changed[0] ^= 1
    results = [reject(lambda: Image(bytes(changed)), 'target digest mutation rejected')]
    results.append(reject(lambda: candidate_record(path, name, body[:-1], linked), 'truncated candidate rejected'))
    shifted = [(dict(f, offset=f['offset'] + 1), w) for f, w in linked]
    results.append(reject(lambda: candidate_record(path, name, body, shifted), 'shifted relocation rejected'))
    wrong = list(linked)
    wrong[0] = (wrong[0][0], ('bytes', b'noncf'.hex()))
    results.append(reject(lambda: candidate_record(path, name, body, wrong), 'wrong literal rejected'))
    wrong = list(linked)
    wrong[1] = (wrong[1][0], ('symbol', 'wrong_callee'))
    results.append(reject(lambda: candidate_record(path, name, body, wrong), 'wrong callee rejected'))
    mutated = bytearray(body)
    mutated[0] ^= 1
    results.append(reject(lambda: candidate_record(path, name, bytes(mutated), linked)
                          if digest(bytes(mutated)) == digest(body) else (_ for _ in ()).throw(AssertionError()),
                          'candidate byte mutation changes identity'))
    return results


def build(directory):
    require(not directory.exists() or not any(directory.iterdir()), 'build directory must be new or empty')
    staged = ROOT / 'work/serde-json-nonce-noinline'
    if not staged.exists():
        subprocess.run(['python3', str(HERE / 'harness/prepare.py')], check=True)
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(directory.resolve()))
    # Path-dependent crate hashes affect codegen-unit ordering. The recorded build root is
    # /home/user/hl115-i3912-next; do not claim that another path produces this body.
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                    '--manifest-path', str(ROOT / HERE.relative_to(ROOT) / 'harness/Cargo.toml')],
                   check=True, env=environment)
    return candidate_functions(directory)


def write_evidence(image, path, target, candidate, data):
    (HERE / 'target.bin').write_bytes(target)
    (HERE / 'candidate.bin').write_bytes(candidate)
    (HERE / 'comparison.json').write_text(json.dumps(data, indent=2) + '\n', encoding="utf-8")
    (HERE / 'target-disassembly.txt').write_text(subprocess.check_output([
        'objdump', '-d', f'--start-address={START}', f'--stop-address={END}', str(NODE)], text=True), encoding="utf-8")
    (HERE / 'candidate-disassembly.txt').write_text(subprocess.check_output([
        'objdump', '-drC', str(path)], text=True), encoding="utf-8")
    frames = subprocess.check_output(['readelf', '--debug-dump=frames', str(NODE)], text=True)
    line = next(line for line in frames.splitlines() if 'pc=0000000004718d40..0000000004718e01' in line)
    (HERE / 'target-fde.txt').write_text(line + '\n', encoding="utf-8")
    (HERE / 'target-data-relocations.txt').write_text(
        ''.join(row + '\n' for _, row in sorted(data_relocations().values())), encoding="utf-8")


def replay(image):
    target = (HERE / 'target.bin').read_bytes()
    candidate = (HERE / 'candidate.bin').read_bytes()
    data = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    expected_target, target_fields = target_record(image)
    require(target == expected_target, 'saved target body differs')
    require(data['comparison_mode'] == 'extent-mismatch' and data['status'] == 'unmatched-negative-evidence',
            'negative record status')
    require(data['target']['body_sha256'] == digest(target), 'target record hash')
    require(data['candidate']['body_sha256'] == digest(candidate), 'candidate record hash')
    require(data['target']['length'] == 193 and data['candidate']['length'] == 189, 'saved extents')
    require(data['target']['non_relocation_bytes'] == 161 and data['candidate']['non_relocation_bytes'] == 157,
            'saved non-relocation counts')
    require(data['aligned_byte_metrics'] is None, 'extent mismatch must not claim aligned-byte metrics')
    return data


def check_manifest():
    manifest = HERE / 'MANIFEST.sha256'
    expected = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        checksum, name = line.split('  ', 1)
        expected[name] = checksum
    actual = {str(path.relative_to(HERE)): digest(path.read_bytes())
              for path in HERE.rglob('*') if path.is_file() and path.name != 'MANIFEST.sha256'
              and '__pycache__' not in path.parts}
    require(actual == expected, 'manifest entries or hashes differ')
    return len(actual)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--manifest', action='store_true')
    args = parser.parse_args()
    if args.manifest:
        print(json.dumps({'manifest_files': check_manifest()}))
        return
    image = Image(NODE.read_bytes())
    if args.replay:
        data = replay(image)
        print(json.dumps({'replay': data['status'], 'target_bytes': 193, 'candidate_bytes': 189}))
        return
    require(args.build is not None, 'use --build DIR, --replay, or --manifest')
    path, name, body, linked = build(args.build)
    target, body, data = record(image, path, name, body, linked)
    data['corruption_controls'] = controls(image, path, name, body, linked)
    if args.write:
        write_evidence(image, path, target, body, data)
        (HERE / 'comparison.json').write_text(json.dumps(data, indent=2) + '\n', encoding="utf-8")
    print(json.dumps({'status': data['status'], 'target_bytes': 193, 'candidate_bytes': len(body),
                      'target_sha256': data['target']['body_sha256'],
                      'candidate_sha256': data['candidate']['body_sha256'],
                      'candidate_relocation_offsets': [f['offset'] for f, _ in linked],
                      'corruption_controls': len(data['corruption_controls'])}, indent=2))


if __name__ == '__main__':
    main()
