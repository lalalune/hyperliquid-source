#!/usr/bin/env python3
"""Compare the time-lock directory function compiled from probe/ with node #115.

The extraction, operand checks and controls are those of the checkpoint worker
packet. This file supplies the function and what its operands must be.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'node_checkpoint_worker', ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker/rebuild.py')
LINK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINK)

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'directory': (0x5a69c10, 'Visor time-lock directory, visor_time_lock.rs:146', 'node-runtime', None)}
LINK.OWN, LINK.ID = {}, 'node-time-lock-directory'
LINK.IMPORTS = {**LINK.IMPORTS, 'DirBuilder7__create': 'DirBuilder'}
LINK.NAMED = {
    'config6CONFIG': 0x64f06c0, 'fu6is_dir': 0x1500a60, 'fu11ensure_dirs28_': 0x1500b90, 'lu6report': 0x150b310,
    'Short$LT$T$GT$$u20$as$u20$core..fmt..Display': 0x582a220, 'Short$LT$T$GT$$u20$as$u20$core..fmt..Debug': 0x582a0a0,
    '6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display3fmt': 0x59dbfb0, 'anyhow..Error$GT$3fmt': 0x1457050}
LINK.check_thread = lambda elf: None  # No thread starts here.


def extract(directory):
    functions, data = LINK.load(directory)
    return LINK.describe({'directory': next(f for f in functions if 'visor_time_lock9directory17h' in f[0])}, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        LINK.require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler function differs')
    bodies, document = LINK.build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(bodies)
        (PACKET / 'records.json').write_bytes(encode(document))
    LINK.require((PACKET / 'rebuilt.bin').read_bytes() == bodies
                 and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        LINK.register(document)
    print(json.dumps(document['summary']))


if __name__ == '__main__':
    main()
