"""Static check of the #115 root timestamp visitor, including the field descriptor path."""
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
START = 0x141b1e0
SIZE = 451
SOURCE_SIZE = 446
SOURCE_SKIP = 26
TARGET_SKIP = 31
DESCRIPTORS = [0x644b4d8, 0x6453248, 0x64679b0, 0x646efb8,
               0x6474358, 0x64798b0, 0x6482708, 0x648c850,
               0x648e7b0, 0x6493a90, 0x64a8368, 0x64bad10]


def path(node):
    for desc in DESCRIPTORS:
        require(node.read(desc+8, 16) == struct.pack('<QQ', 12, 4), 'timestamp layout')
        require(node.dynamic[desc+24] == (8, 0x3d5e950), 'visit slot')
        require(node.dynamic[desc+32] == (8, 0x3d5e820), 'create slot')
    thunk = 0x3d5e950
    require((thunk, thunk+6) in node.fdes, 'thunk extent')
    code = node.read(thunk, 6)
    require(code[:2] == b'\xff\x25', 'thunk opcode')
    slot = thunk + 6 + struct.unpack_from('<i', code, 2)[0]
    require(slot == 0x64df5a0 and node.dynamic[slot] == (8, START), 'timestamp jump')
    return dict(descriptors=DESCRIPTORS, thunk=thunk, slot=slot)


def build(where):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'root-timestamp', '--', '-Clink-arg=-Wl,--emit-relocs,--no-relax']
    print(' '.join(cmd), flush=True)
    env = dict(os.environ, CARGO_HOME=str(where / 'home'), CARGO_TARGET_DIR=str(where / 'target'))
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    return (where / 'target/release/root-timestamp').read_bytes()


def analyze(src, node):
    va, = [a for a, (name, n) in src.functions.items() if '14root_timestamp9timestamp' in name and n == SOURCE_SIZE]
    function_va = va
    va += SOURCE_SKIP
    start = START + TARGET_SKIP
    size = SIZE - TARGET_SKIP
    data = src.read(va, size)
    native = node.read(start, size)
    result = leaf.compare(src, node, va, start, size, data, native)
    count = leaf.controls(src, node, va, start, data, native)
    require(result['unmasked'] == 360 and len(result['relocations']) == 15, 'field count')
    # Resolve the shared buffered fallback independently in this ELF.
    fallback = result['relocations'][0]
    require(fallback['target_destination'] == leaf.COLD, 'cold edge')
    cold = fallback['compiled_destination']
    require(src.functions[cold][1] == 432, 'cold extent')
    proof = leaf.compare(src, node, cold, leaf.COLD, 432, src.read(cold, 432), node.read(leaf.COLD, 432))
    row = dict(start=start, end=START+SIZE, target_fde=node.fdes[START, START+SIZE],
               target_function_start=START, source_function_start=function_va,
               source_function_size=SOURCE_SIZE, target_function_size=SIZE,
               target_body_sha256=leaf.sha(native), source_va=va, source_fde=src.fdes[function_va, function_va+SOURCE_SIZE],
               source_offset=0, source_body_sha256=leaf.sha(data), symbol=src.functions[function_va][0],
               controls_rejected=count, path=path(node), **result)
    print(f'{start:#x} length={size} raw_equal={size-len(result["raw_difference_offsets"])} '
          f'unmasked=360/360 fields_bound=15 rejected={count} fallback_fields={len(proof["relocations"])}')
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
