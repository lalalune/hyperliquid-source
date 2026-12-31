#!/usr/bin/env python3
"""Say for each relocation field of the two windows where it leads, how that is known, and what our object has there. See README.md.

  operands.py --write | --check    operands.tsv from comparison.json, the census of the two matches and #115

New code, MIT. #115 is read as data and never run.
"""
import collections
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-relocation-engine'))
import engine  # noqa: E402

MATCH = {0x3691520: 'RE-001-node115-staking-l1-vote', 0x469fe90: 'RE-001-node115-staking-link-confirm'}
# Bodies written only for their signature (README of the match); the first four are Rust functions of the harness, the others declarations.
STAND_IN = {0x3f0ed80, 0x3f0e380, 0x3f0e460, 0x3cc87b0, 0x4224b30, 0x3c3f5a0, 0x4224130, 0x15ed960}
COLUMNS = ['window', 'offset', 'destination', 'class', 'basis', 'our_object', 'detail']


def ours(field, census):
    """What our own object has where #115 leads for this field: (kind, detail)."""
    final, check = field[4], census['check']
    if final in STAND_IN:
        return 'stand-in', 'only the signature is ours; ' + check.split(', RELATIVE')[0]
    if check.startswith('constant'):
        return 'equal', check
    if 'equal outside fields' in check:
        return 'equal', check
    if 'different' in check:
        return 'other-type', check
    if check.startswith('record with pointers'):
        return 'not-compared', check
    return 'named', census['symbol']


def table():
    out = []
    for record in json.loads((HERE / 'comparison.json').read_text())['records']:
        rows = json.loads((HERE.parent / MATCH[record['start']] / 'census.json').read_text())['records'][0]['relocations']
        census = {}
        for r in rows:
            engine.need(r['offset'] not in census, 'duplicated census offset')
            census[r['offset']] = r
        engine.need(len({f[0] for f in record['fields']}) == len(record['fields']), 'duplicated field offset')
        engine.need({f[0] for f in record['fields']} == set(census), 'fields of the census')
        for f in record['fields']:
            engine.need(f[3] == census[f[0]]['target_destination'] + f[2] + 4, 'the census and the engine give one destination')
            kind, detail = ours(f, census[f[0]])
            out.append([hex(record['start']), str(f[0]), f[4] if isinstance(f[4], str) else hex(f[4]), f[5], 'read' if f[6] == 'read' else 'predicted: ' + f[6], kind, detail])
    return out


def main():
    rows = table()
    text = '\t'.join(COLUMNS) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)
    if '--write' in sys.argv:
        (HERE / 'operands.tsv').write_text(text)
    engine.need((HERE / 'operands.tsv').read_text() == text, 'operands.tsv is not reproduced')
    for window in map(hex, MATCH):
        part = [r for r in rows if r[0] == window]
        print(window, len(part), 'fields:', dict(sorted(collections.Counter(r[4].split(':')[0] for r in part).items())), 'of the read ones our object is',
              dict(sorted(collections.Counter(r[5] for r in part if r[4] == 'read').items())))
    image = engine.Image()
    slots = {int(k): int(v) for k, v in zip(image.slots, image.addends)}
    for r in rows:
        if r[5] == 'not-compared':  # a panic Location (path, length, line, column) or a vtable
            at = int(r[2], 16)
            size, line, column = struct.unpack('<QII', image.read(at + 8, 16))
            path = image.read(slots[at], size).decode() if at in slots and image.section(slots[at]) == '.rodata' and size < 200 else None
            print(' ', r[0], '+' + r[1], r[2], f'Location {path}:{line}:{column}' if path else 'record with code pointers')


if __name__ == '__main__':
    main()
