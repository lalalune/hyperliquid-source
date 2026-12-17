"""Static check of the #115 root date visitor, including the field descriptor path."""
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
START = 0x141bdb0
SIZE = 265
SITES = {0x3c51940: 0x3c51aea, 0x3c63df0: 0x3c63f95,
         0x3c650b0: 0x3c65255, 0x3d1ead0: 0x3d1eb06}


def path(node):
    ends = {a: b for a, b in node.fdes}
    for owner, site in SITES.items():
        code = node.read(owner, ends[owner] - owner)
        ins, = [i for i in leaf.MD.disasm(code, owner) if i.address == site]
        require(ins.mnemonic == 'lea' and leaf.fields(site, bytes(ins.bytes)) == {3: (2, 0x6476f30)},
                'descriptor reference')
    for desc in [0x6476f30, 0x648ee18]:
        require(node.read(desc+8, 16) == struct.pack('<QQ', 4, 4), 'date layout')
        require(node.dynamic[desc+24] == (8, 0x150d550), 'visit slot')
        require(node.dynamic[desc+32] == (8, 0x150d540), 'create slot')
    thunk = 0x150d550
    code = node.read(thunk, ends[thunk] - thunk)
    require(len(code) == 6 and code[:2] == b'\xff\x25', 'thunk opcode')
    slot = thunk + 6 + struct.unpack_from('<i', code, 2)[0]
    require(slot == 0x64df5f8 and node.dynamic[slot] == (8, START), 'date jump')
    return dict(sites=list(SITES.values()), descriptors=[0x6476f30, 0x648ee18],
                thunk=thunk, slot=slot)


def build(where):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
           '--bin', 'root-date', '--', '-Clink-arg=-Wl,--emit-relocs,--no-relax']
    print(' '.join(cmd), flush=True)
    env = dict(os.environ, CARGO_HOME=str(where / 'home'), CARGO_TARGET_DIR=str(where / 'target'))
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    return (where / 'target/release/root-date').read_bytes()


def analyze(src, node):
    va, = [a for a, (name, n) in src.functions.items() if '9root_date4date' in name and n == SIZE]
    data = src.read(va, SIZE)
    native = node.read(START, SIZE)
    result = leaf.compare(src, node, va, START, SIZE, data, native)
    count = leaf.controls(src, node, va, START, data, native)
    require(result['unmasked'] == 233 and len(result['relocations']) == 8, 'field count')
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
          f'unmasked=233/233 fields_bound=8 rejected={count} fallback_fields={len(proof["relocations"])}')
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
