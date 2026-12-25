#!/usr/bin/env python3
"""Reproduce the rejected one-sided LSDA layout and its exact differences."""
import json
import struct

from extract import uw
from image import Outside, check, sha, word
from predict import HERE, OBJECTS, load, place_unwind
from verify import reject


def run():
    trace = json.loads((HERE/'prediction.json').read_bytes())
    records = json.loads((HERE/'records.json').read_bytes())
    payload = (HERE/'unwind.bin').read_bytes()
    # Make *all* proposed LSDA bytes inaccessible in addition to the seven
    # text and FDE ranges, including any trailing section alignment.
    img = Outside()
    obj = load(HERE/'objects.json', OBJECTS)
    section = '.gcc_except_table'
    tables = img.parts[section]
    base = img.base[section]
    for row in records['unwind']:
        if row['section'] != section:
            continue
        start, size = row['address'], row['size']
        img.hidden.append((start, start+size))
        tables[start-base:start-base+size] = bytes([0xcc])*size
        reject(lambda: img.at(start, size, section))
    roots = {k: trace['assignments'][k] for k in obj['roots'].values()}
    blocks, notes = place_unwind(img, roots, obj['functions'])
    check(notes == trace['unwind'] and b''.join(blocks[k][-1] for k in sorted(blocks)) == payload,
          'dependence on an obscured exception table')
    print('all seven full LSDA sections overwritten: prediction unchanged')
    flank = next(n['flank'] for n in notes.values() if n['flank'])
    for pos in (flank['duplicate'], flank['before'][0], flank['after'][0]):
        tables[pos-base] ^= 1
        reject(lambda: place_unwind(img, roots, obj['functions']))
        tables[pos-base] ^= 1
        print('corrupt independent table rejected', hex(pos))
    positions = []
    for row in records['unwind']:
        pos, size = row['source_offset'], row['size']
        section, va = row['section'], row['address']
        notes = trace['unwind'][hex(row['owner'])]
        block = bytearray(payload[pos:pos+size])
        # The initial hypothesis packed all tables immediately against the
        # following disjoint reference, ignoring any trailing record.
        if notes['flank']:
            shift = notes['flank']['after'][1]
            if section == '.eh_frame':
                struct.pack_into('<i', block, 17, word(block, 17)+shift)
            else:
                va += shift
        positions.append((row['owner'], section, va, block))
    digest = sha(b''.join(b for _, _, _, b in positions))
    check(digest == 'a899cc61fd6883430aebfa53d45f04ca182153d832c338ab03bbecc0c17d4045',
          'initial one-sided prediction changed')
    print('rejected unwind prediction', digest)
    target = uw.load_target()
    failures = 0
    for owner, section, va, block in positions:
        off = target._offset(section, va)
        actual = target.data[off:off+len(block)]
        bad = [i for i, (a, b) in enumerate(zip(block, actual, strict=True)) if a != b]
        print(hex(owner), section, hex(va), 'unequal', len(bad), 'of', len(block), 'first', bad[:6])
        failures += bool(bad)
    check(failures == 6, 'one-sided layout must fail on three FDE/table pairs')
    print('rejected', failures, 'of', len(positions), 'records')


if __name__ == '__main__':
    run()
