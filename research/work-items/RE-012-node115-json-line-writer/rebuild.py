#!/usr/bin/env python3
"""Compare the JSON line writer compiled from probe/ with node #115, at every address it occurs.

The extraction, operand checks, controls and the check of copies are those of the
latency record packet. This file supplies the functions and what may differ.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
RECORD = ROOT / 'research/work-items/RE-012-node115-abci-latency-record'
SPEC = importlib.util.spec_from_file_location('abci_latency_record', RECORD / 'rebuild.py')
WRITER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WRITER)
LINK = WRITER.LINK

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'put': (0x50e6e50, 'JSON line writer, one per record type', 'foundation', None),
    'line': (0x14c37f0, 'Line append with a timed flush', 'foundation', None)}
# Compiler symbol text that names one function of each body.
SYMBOLS = {'put': 'records3put17h', 'line': 'records5Liner4line17h',
           # Already registered. Compiled here to recognize the copies that the line writer calls.
           'error': 'drop_in_place$LT$std..io..error..Error$GT$17h'}
LINK.OWN, LINK.ID = {'records5Liner4line': 'line'}, 'json-line-writer'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'memcpy': 'memcpy',
                '_rjem_malloc': '_rjem_malloc', 'handle_error': 'handle_error'}
LINK.NAMED = {
    'Record$GT$9serialize': 0x51c9fd0, 'do_reserve_and_handle': 0x14cac50, 'records5Liner4file': 0x14c3950,
    'own_io_drop': 0x50f0580, 'drop_in_place$LT$std..io..error..Error$GT$': 0x14c4d00,
    'metrics4Gate3due': 0x154ce40, '9flush_buf': 0x1533e80, 'write_all_cold': 0x1533d60}


def extract(directory):
    functions, data = LINK.load(directory)
    pick = {key: next(f for f in functions if text in f[0]) for key, text in SYMBOLS.items()}
    # The line writer drops an I/O error through the copy of its own crate, the append through that of base.
    name = next(r[2][0] for r in pick['put'][2] if 'io..error..Error' in r[2][0])
    pick['error'] = next(f for f in functions if f[0] == name.removeprefix('.text.'))
    return LINK.describe(pick, data, {name: 'own_io_drop'})


def rules_of(compiled):
    """What may differ between copies: the serializer of each record type, and each crate's error drop."""
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    extents = {f['start'] for f in elf.fdes}
    errors = set(LINK.masked_matches(elf, compiled['error']))
    return {'put': {'Record$GT$9serialize': lambda a: a in extents, 'own_io_drop': lambda a: a in errors}}


def build(compiled):
    bodies, document = LINK.build({key: compiled[key] for key in LINK.FUNCTIONS})
    more = WRITER.copies(compiled, document, rules_of(compiled), ['Record$GT$9serialize'])
    # The record writers of the other packet and the line writers they call.
    writers = [r for r in json.loads((RECORD / 'records.json').read_bytes())['records'] if r['function'] == 'write']
    lines = {int(v, 16) for r in writers for k, v in r.get('own_operands', {}).items() if 'records3put' in k}
    lines.add(WRITER_FIRST)
    document['records'] += more
    document['summary'].update(
        copies=len(more), copy_bytes=sum(r['bytes'] for r in more), record_writers=len(writers),
        called_by_a_record_writer=len(lines & {r['start'] for r in document['records']}))
    return bodies, document


WRITER_FIRST = 0x50e6e50  # Called by the first record writer, 0x4e3d2c0.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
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
    if args.register:
        LINK.register(document)
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
