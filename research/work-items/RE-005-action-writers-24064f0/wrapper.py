"""Test the Unvalidated name on SendToEvmWithDataAction.data in an isolated copy."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-payload-links-24064f0'))
from links import ROOT, compare, digest, encode, require, rust

VA = 0x24580c0


def build(out):
    out = out.resolve()
    require(out.is_relative_to((ROOT / 'work').resolve()) and not out.exists(), 'new work/ directory required')
    lib = 'src/node115-alt-trading-action-serialize'
    harness = out / rust.REL / 'harness'
    shutil.copytree(ROOT / lib, out / lib)
    shutil.copytree(rust.HERE / 'harness', harness)
    subprocess.run(['git', 'apply', '--no-index', str(HERE / 'wrapper.patch')], cwd=out, check=True)
    for name in ('node115-risk-spot-keyed-refresh', 'node115-base', 'node-runtime',
                 'node115-db', 'node115-consensus', 'net-utils'):
        (out / 'src' / name).symlink_to(ROOT / 'src' / name)
    other = 'RE-012-node115-tuple-line-writers'
    (harness.parent.parent / other).symlink_to(rust.HERE.parent / other)
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS='12', CARGO_BUILD_JOBS='4',
               CARGO_TARGET_DIR=str(out / 'target12'), RUSTFLAGS='-C save-temps')
    rust.FIXED.symlink_to(out)
    try:
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                        '--target', rust.TRIPLE, '--manifest-path',
                        str(rust.FIXED / rust.REL / 'harness/Cargo.toml'), '--bin', 'shared',
                        '--bin', 'indented'], env=env, check=True)
    finally:
        rust.FIXED.unlink()
    return out / 'target12'


def extract(directory):
    funcs = []
    for path in sorted(directory.glob(rust.TRIPLE + '/release/deps/shared-*.o')):
        if path.read_bytes().startswith(b'\x7fELF'):
            funcs.extend((path, *f) for f in rust.read_object(path)[0])
    (obj, name, body, fields), = [
        f for f in funcs if '15serialize_field' in f[1]
        and [bytes.fromhex(v) for _, (k, v) in f[3] if k == 'bytes'] == [b'data', b'Unvalidated']]
    (caller, offset, size), = [(n, f['offset'], len(b)) for p, n, b, fs in funcs
                               if p == obj and 'SendToEvmWithDataAction' in n
                               for f, q in fs if q == ('symbol', name)]
    callees = []
    for field, (kind, symbol) in fields:
        if kind == 'symbol':
            callee, = [len(b) for _, n, b, _ in funcs if n == symbol]
            callees.append(callee)
    return dict(object=obj.name, object_sha256=digest(obj.read_bytes()), symbol=name,
                source=body.hex(), fields=fields, caller=caller, caller_offset=offset,
                caller_size=size, callee_sizes=callees)


def measure(record):
    image = rust.Image(rust.NODE.read_bytes())
    body = bytes.fromhex(record['source'])
    target = image.body(VA)
    require(len(target) == len(body) == 107, 'wrong extent')
    relocs = [f for f, _ in record['fields']]
    result = compare(body, target, relocs)
    require(result['relocation_qualified'], 'wrong code')
    require(not compare(body[:-1] + b'\x00', target, relocs)['relocation_qualified'], 'bad return survived')
    destinations = []
    for f, ref in record['fields']:
        dest = image.operand(VA, f['offset'])
        if f['kind'] == 2:
            require(rust.refers(image, VA, f['offset'], ref) is True, 'bad literal')
            require(not rust.refers(image, VA, f['offset'], ('bytes', '00' + ref[1][2:])), 'bad key survived')
        else:
            require(f['kind'] == 4 and dest in image.ends, 'not an FDE')
        destinations.append(dest)
    require(image.operand(0x240eef0, 809) == VA, 'wrong inbound call')
    return dict(target_sha256=rust.SHA, start=VA, end=image.ends[VA], target_body_sha256=digest(target),
                build=record, comparison=result, destinations=destinations,
                callee_sizes=[len(image.body(dest)) for dest in destinations if dest in image.ends])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    out = HERE / 'wrapper.json'
    directory = build(args.build) if args.build else args.objects
    result = measure(extract(directory) if directory else json.loads(out.read_bytes())['build'])
    if args.write:
        require(directory, 'build required')
        out.write_bytes(encode(result))
    require(out.read_bytes() == encode(result), 'changed wrapper evidence')
    print(rust.SHA, hex(VA), digest(out.read_bytes()), result['build']['caller_size'],
          result['build']['callee_sizes'], result['callee_sizes'], result['comparison']['raw_equal_bytes'])
