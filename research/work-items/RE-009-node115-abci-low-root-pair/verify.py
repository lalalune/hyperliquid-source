"""Static check of the #115 root 64-byte visitor, including the field descriptor path."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-009-node115-abci-low-root-writers'
spec = importlib.util.spec_from_file_location('leaf', BASE / 'verify.py')
leaf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(leaf)
require = leaf.require
START = 0x141b8a0
SIZE = 252


def path(node):
    desc = 0x64886b0
    require(node.read(desc+8, 16) == struct.pack('<QQ', 64, 1), 'pair layout')
    require(node.dynamic[desc+24] == (8, START), 'visit slot')
    thunk = 0x141b890
    require(node.dynamic[desc+32] == (8, thunk), 'create slot')
    require((thunk, thunk+6) in node.fdes, 'thunk extent')
    code = node.read(thunk, 6)
    require(code[:2] == b'\xff\x25', 'thunk opcode')
    slot = thunk + 6 + struct.unpack_from('<i', code, 2)[0]
    require(slot == 0x64df4f8 and node.dynamic[slot] == (8, 0x141a020), 'create jump')
    return dict(descriptor=desc, thunk=thunk, slot=slot)


def build(where):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'root-pair', '--', '-Clink-arg=-Wl,--emit-relocs,--no-relax']
    print(' '.join(cmd), flush=True)
    env = dict(os.environ, CARGO_HOME=str(where / 'home'), CARGO_TARGET_DIR=str(where / 'target'))
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    return (where / 'target/release/root-pair').read_bytes()


def analyze(src, node):
    va, = [a for a, (name, n) in src.functions.items() if '9root_pair4pair' in name and n == SIZE]
    data = src.read(va, SIZE)
    native = node.read(START, SIZE)
    result = leaf.compare(src, node, va, START, SIZE, data, native)
    count = leaf.controls(src, node, va, START, data, native)
    require(result['unmasked'] == 220 and len(result['relocations']) == 8, 'field count')
    # Resolve the shared buffered fallback independently in this ELF.
    fallback = result['relocations'][0]
    require(fallback['target_destination'] == leaf.COLD, 'cold edge')
    cold = fallback['compiled_destination']
    require(src.functions[cold][1] == 432, 'cold extent')
    proof = leaf.compare(src, node, cold, leaf.COLD, 432, src.read(cold, 432), node.read(leaf.COLD, 432))
    row = dict(start=START, end=START+SIZE, target_fde=node.fdes[START, START+SIZE],
               target_body_sha256=leaf.sha(native), source_va=va, source_fde=src.fdes[va, va+SIZE],
               source_offset=0, source_body_sha256=leaf.sha(data), symbol=src.functions[va][0],
               controls_rejected=count, path=path(node), **result)
    print(f'{START:#x} length={SIZE} raw_equal={SIZE-len(result["raw_difference_offsets"])} '
          f'unmasked=220/220 fields_bound=8 rejected={count} fallback_fields={len(proof["relocations"])}')
    return dict(target_sha256=leaf.SHA, records=[row], supporting_fallback=proof), data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = leaf.TARGET.read_bytes()
    require(leaf.sha(target) == leaf.SHA, 'wrong #115 image')
    print(HERE.name, leaf.SHA, flush=True)
    node = leaf.Image(target, target=True)
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        first, second = [build(Path(tmp) / s) for s in ('one', 'two')]
        print('two build hashes', leaf.sha(first), leaf.sha(second))
        require(first == second, 'two builds differ')
        result, body = analyze(leaf.Image(first), node)
    leaf.replay(HERE, result, body, node, args.write)


if __name__ == '__main__':
    main()
