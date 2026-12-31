#!/usr/bin/env python3
"""Compare the releases of the rejection task and its record writer, compiled from probe/, with node #115.

The extraction, operand checks and controls are those of the latency record packet.
This file supplies the functions, and what may differ between copies of one body.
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
    'append': (0x4e3d890, 'Rolling record writer, append with the current time', 'foundation', None),
    'writer': (0x5a4d200, 'Drop of the rolling record writer, with its last flush', 'foundation', None),
    'future': (0x5a3d8e0, 'Drop of the rejection greeting task, connections.rs:571', 'node-runtime', 'rust-core'),
    'log': (0x5a8c110, 'Arc::drop_slow of the locked rejection log', 'node-runtime', 'rust-alloc'),
    'write': (0x5a40000, 'Drop of a typed frame write', 'transport', 'rust-core'),
    'greeting': (0x5a50710, 'Drop of the ABCI stream greeting', 'transport', 'rust-core'),
    'maps': (0x5a5c000, 'Drop of a pair of L1Maps with 96-byte entries', 'foundation', 'rust-core')}
# Compiler symbol text of each body. The last four are compiled to recognize callees, not claimed.
SYMBOLS = {
    'append': 'records6Writer6append17h', 'writer': 'drop_in_place$LT$base..records..Writer$GT$17h',
    'future': 'drop_in_place$LT$node..connections..reject..$u7b$$u7b$closure$u7d$$u7d$$GT$17h',
    'log': 'Arc$LT$T$C$A$GT$9drop_slow17h', 'write': 'drop_in_place$LT$net_utils..tcp..write..write_bincode',
    'greeting': 'drop_in_place$LT$node..connections..Greeting$GT$17h',
    'maps': 'drop_in_place$LT$node..connections..SignatureMaps$GT$17h',
    'map': 'drop_in_place$LT$node..connections..L1Map$GT$17h',
    'file': 'Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File$GT$$GT$$GT$17h',
    'registration': 'drop_in_place$LT$base..records..Registration$GT$17h',
    'frame': 'Stream..write_body..$u7b$$u7b$closure$u7d$$u7d$$GT$17h'}
POLL = 'connections6reject28_$u7b$$u7b$closure$u7d$$u7d$17h'
LINK.OWN = {'connections..Greeting$GT$': 'greeting', 'connections..SignatureMaps$GT$': 'maps',
            'records..Writer$GT$': 'writer', '9drop_slow': 'log'}
LINK.ID = 'rejection-task'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'panic_in_cleanup': 'panic_in_cleanup', 'close': 'close',
                'dying_next': 'dying_next', 'utc3Utc3now': 'utc3Utc3now'}
LINK.NAMED = {
    'Writer6rolled': 0x1546570, 'Liner3new': 0x14c3b30, 'Liner4file': 0x14c3950, 'records3put': 0x50df590,
    'records..Liner$GT$': 0x4e507b0, 'metrics5FLUSH': 0x64ffe50, '9flush_buf': 0x1533e80,
    'drop_in_place$LT$std..io..error..Error$GT$': 0x14c4d00,
    'BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop': 0x582c410, 'option..Option$LT$std..io': 0x5a3d500,
    'Registration$u20$as$u20$core..ops..drop..Drop': 0x1570bf0, 'records..Registration$GT$': 0x5a507c0,
    'asynchronous..Stream$GT$': 0x5a50650, 'Stream..write_body': 0x5a59590, 'connections..L1Map$GT$': 0x5a3f760}
# The same pair of L1Maps, with the first tree released out of line. Not reproduced here.
OTHER_PAIRS = (0x26b7430, 0x2ac9060, 0x2cabdf0)


def extract(directory):
    """The task's drop comes from the unit of its poll, the other bodies from the build with more units."""
    functions, data = LINK.load(Path(directory) / '7')
    picked = {}
    for path in sorted((Path(directory) / '3').glob('target/release/deps/hl-*.node.*.rcgu.o')):
        unit = list(LINK.object_functions(path))
        if any(POLL in f[0] for f in unit):
            name, body, rows, value = next(f for f in unit if SYMBOLS['future'] in f[0])[:4]
            picked['future'] = name, body, [(r[0] - value, *r[1:]) for r in sorted(rows, key=lambda r: r[0])]
    for key, text in SYMBOLS.items():
        if key != 'future':
            # Units may inline differently. The first copy is used, and build() rejects it if it is not the target's.
            picked[key] = next(f for f in functions if text in f[0])
    return LINK.describe({key: picked[key] for key in SYMBOLS}, data)


def check_pairs(elf, labels):
    """The unreproduced pair drops are complete, alike, and release an L1Map at +0x20 when unwinding."""
    ends = {f['start']: f['end'] for f in elf.fdes}
    for start in OTHER_PAIRS:
        LINK.require(ends.get(start) == start + 264, f'{start:#x}: unexpected extent')
        code = elf.read(start, 264)
        LINK.require(code[0xee:0xf6] == bytes.fromhex('4883c3204889dfe8'), f'{start:#x}: no second half')
        callee = start + 0xfa + LINK.struct.unpack_from('<i', code, 0xf6)[0]
        LINK.require('L1Map' in labels.get(callee, ''), f'{start:#x}: second half is not an L1Map')


def rules_of(compiled):
    """What may differ between copies: the record type, and drop glue, which each crate compiles for itself."""
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    registry = LINK.BASE.load_registry(ROOT)
    destructors = WRITER.bufwriter_drops(elf, registry)
    labels = {w['start']: w['label'] for w in registry['windows']}
    check_pairs(elf, labels)
    extents = {f['start'] for f in elf.fdes}
    like = {key: set(LINK.masked_matches(elf, compiled[key]))
            for key in ('maps', 'map', 'file', 'registration', 'frame')}
    labelled = lambda *texts: lambda a: all(t in labels.get(a, '') for t in texts)  # noqa: E731
    return {
        'append': {'records..Liner$GT$': labelled('Flushing drop of the lazy append writer'),
                   'records3put': lambda a: a in extents},
        'writer': {'option..Option': lambda a: a in like['file'],
                   'records..Registration$GT$': lambda a: a in like['registration'],
                   'BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop': lambda a: a in destructors},
        'write': {'Stream..write_body': lambda a: a in like['frame']},
        'greeting': {'connections..SignatureMaps$GT$': lambda a: a in like['maps'] or a in OTHER_PAIRS},
        'maps': {'connections..L1Map$GT$': lambda a: a in like['map'],
                 'dying_next': labelled('btree::map::IntoIter', 'dying_next')},
        'future': {}, 'log': {}}


# Each copy belongs to its own crate or record type, so it must not share these with another copy.
ONCE = ['records3put', 'option..Option', 'records..Registration$GT$',
        'connections..SignatureMaps$GT$', 'connections..L1Map$GT$']


def build(compiled):
    bodies, document = LINK.build({key: compiled[key] for key in LINK.FUNCTIONS})
    more = WRITER.copies(compiled, document, rules_of(compiled), ONCE)
    document['records'] += more
    LINK.require(sum(len(r['equal_fdes']) for r in document['records'] if 'copy_of' not in r)
                 == len(document['records']), 'A copy is not listed')
    document['summary'].update(
        copies=len(more), copy_bytes=sum(r['bytes'] for r in more), all_windows=len(document['records']),
        all_bytes=sum(r['bytes'] for r in document['records']),
        all_first_party_bytes=sum(r['bytes'] for r in document['records'] if r['dependency'] is None))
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
