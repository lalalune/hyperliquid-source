#!/usr/bin/env python3
"""Compare the argument reader and wallet loader of hl_node.rs compiled from probe/ with node #115.

The extraction, operand checks and controls are those of the latency record packet.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'abci_latency_record', ROOT / 'research/work-items/RE-012-node115-abci-latency-record/rebuild.py')
WRITER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WRITER)
LINK = WRITER.LINK

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'args': (0x564cce0, 'Command, chain and key from the command line, hl_node.rs:21', 'node-runtime', None),
    'wallet': (0x564a410, 'Wallet from the key argument, hl_node.rs:493', 'node-runtime', None)}
SYMBOLS = {'args': '7hl_node4args17h', 'wallet': '7hl_node6wallet17h'}
LINK.OWN, LINK.ID = {}, 'hl-node-arguments'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'memcpy': 'memcpy', '_rjem_malloc': '_rjem_malloc',
                'handle_error': 'handle_error', 'panic_in_cleanup': 'panic_in_cleanup',
                'result13unwrap_failed': 'result13unwrap_failed', 'option13unwrap_failed': 'option13unwrap_failed',
                'option13expect_failed': 'option13expect_failed',
                'wallet..H256$u20$as$u20$core..str..traits..FromStr': 'H256$u20$as$u20$core..str..traits..From'}
LINK.NAMED = {
    'ArgMatches8value_of': 0x4e4ca30, 'hl_node7Command3new': 0x5654bf0, 'SigningKey10from_bytes': 0x15ae7f0,
    'wallet7address': 0x16a22e0, 'wallet6Wallet3new28_': 0x1588690}


def extract(directory):
    functions, data = LINK.load(directory)
    return LINK.describe({key: next(f for f in functions if text in f[0]) for key, text in SYMBOLS.items()}, data)


def build(compiled):
    bodies, document = LINK.build(compiled)
    LINK.require(all(len(r['equal_fdes']) == 1 for r in document['records']), 'A body occurs more than once')
    return bodies, document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1, sort_keys=True) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        LINK.require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
    bodies, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(bodies)
        (PACKET / 'records.json').write_bytes(encode(document))
    LINK.require((PACKET / 'rebuilt.bin').read_bytes() == bodies
                 and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
