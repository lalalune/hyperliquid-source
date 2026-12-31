#!/usr/bin/env python3
"""Compare the line writers for tuple records compiled from probe/ with node #115.

The extraction, operand checks and controls are those of the latency record packet.
This file supplies the functions, and reads the keys of each tuple element.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = ROOT / 'research/work-items'
SPEC = importlib.util.spec_from_file_location(
    'abci_latency_record', ITEMS / 'RE-012-node115-abci-latency-record/rebuild.py')
WRITER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WRITER)
LINK = WRITER.LINK

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'timed': (0x50e39e0, 'JSON line writer of (time, element)', 'foundation', None),
    'numbered': (0x50e4c70, 'JSON line writer of (null, number, EVM block)', 'foundation', None),
    'placed': (0x50e32a0, 'JSON line writer of (hash, null, block number and index)', 'foundation', None),
    'counted': (0x50dfa20, 'JSON line writer of (hash, null, number)', 'foundation', None),
    'filled': (0x50e5300, 'JSON line writer of (address, fill)', 'foundation', None)}
# Compiler symbol text of a callee that only this writer has.
ONLY = {'timed': ('collect_str',), 'numbered': ('itoa..private', 'Block$GT$'), 'placed': ('Place$GT$',),
        'counted': ('itoa..private', 'pairs..Hash'), 'filled': ('Fill$GT$',), 'first': ('Record$GT$',)}
LINK.OWN, LINK.ID = {}, 'tuple-line-writer'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'memcpy': 'memcpy', '_rjem_malloc': '_rjem_malloc',
                'handle_error': 'handle_error', 'itoa..private': 'itoa 1.0.11', 'base6to_hex': 'to_hex_raw',
                'format_escaped_str_contents': 'format_escaped_str_contents', 'collect_str': 'collect_str'}
LINK.NAMED = {
    'Block$GT$9serialize': 0x5af62f0, 'pairs..Hash': 0x4e2d7f0,
    'Place$GT$9serialize': 0x5b57620, 'Fill$GT$9serialize': 0x514c900, 'records5Liner4line': 0x14c37f0,
    'drop_in_place$LT$std..io..error..Error$GT$': 0x50f0580, 'itoa..private': 0x50fc010, 'collect_str': 0x4fcd860,
    'format_escaped_str_contents': 0x50a3510, 'base6to_hex': 0x2eabb50,
    'own_reserve': 0x5963a10, 'base_reserve': 0x14cac50}
ELEMENT = 'Block$GT$9serialize'
ELEMENTS = (0x5af62f0, 0x51addb0, 0x5b57620, 0x514c900)


def extract(directory):
    functions, data = LINK.load(directory)
    writers = {f[0]: f for f in functions if 'records3put17h' in f[0]}.values()
    has = lambda f, text: any(text in r[2][0] for r in f[2])  # noqa: E731
    pick = {}
    for key, texts in ONLY.items():
        found = [f for f in writers if all(has(f, text) for text in texts)]
        LINK.require(len(found) == 1, f'{key}: {len(found)} candidates')
        pick[key] = found[0]
    # `first` grows its text only in the append, which is code of base. The others also grow it themselves.
    reserve = lambda f: {r[2][0] for r in f[2] if 'do_reserve_and_handle' in r[2][0]}  # noqa: E731
    base, = reserve(pick['first'])
    own, = set().union(*(reserve(f) for f in pick.values())) - {base}
    return LINK.describe(pick, data, {base: 'base_reserve', own: 'own_reserve'})


def keys(elf, start):
    """Strings passed as `lea rsi, [rip + x]` and, within two instructions, `mov edx, length`."""
    end = next(f['end'] for f in elf.fdes if f['start'] == start)
    code, found = elf.read(start, end - start), []
    at = code.find(b'\x48\x8d\x35')
    while at >= 0:
        length = code.find(b'\xba', at + 7, at + 13)
        if length >= 0:
            size, = LINK.struct.unpack_from('<I', code, length + 1)
            where = start + at + 7 + LINK.struct.unpack_from('<i', code, at + 3)[0]
            LINK.require(size < 64, f'{start + at:#x}: not a key')
            text = elf.read(where, size).decode()
            found += [text] if text != '}' else []
        at = code.find(b'\x48\x8d\x35', at + 7)
    return found


def rules_of(elf):
    """Only the element of (time, element) may differ between copies."""
    extents = {f['start'] for f in elf.fdes}
    return {'timed': {ELEMENT: lambda a: a in extents}}


def build(compiled):
    bodies, document = LINK.build({key: compiled[key] for key in LINK.FUNCTIONS})
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    more = WRITER.copies(compiled, document, rules_of(elf), [ELEMENT])
    document['records'] += more
    LINK.require(sum(len(r['equal_fdes']) for r in document['records'] if 'copy_of' not in r)
                 == len(document['records']), 'A copy is not listed')
    document['summary'].update(copies=len(more), copy_bytes=sum(r['bytes'] for r in more))
    # The same source must still give the line writer of the earlier packet.
    earlier = json.loads((ITEMS / 'RE-012-node115-json-line-writer/compiled.json').read_bytes())['put']
    LINK.require(WRITER.masked(compiled['first']) == WRITER.masked(earlier), 'The earlier line writer differs')
    document['elements'] = {hex(a): keys(elf, a) for a in ELEMENTS}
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
