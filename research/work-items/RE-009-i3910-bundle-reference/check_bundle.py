"""Exercise the String method pointers, config relocation and the real negative build."""
import copy
import json
from pathlib import Path
import sys

from verify_bundle import (HERE, GUARD, Image, Scan, check, erase, linked_config, linked_pattern,
                           linked_writer, predict, sha, shard_data)


def rejected(name, action):
    try:
        action()
    except ValueError as error:
        print('rejected', name, '-', error)
        return
    raise ValueError('accepted ' + name)


def main():
    canonical = json.loads((HERE / 'compiler.json').read_bytes())
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / 'negative-compiler.json'
    control = json.loads(path.read_bytes())
    print('negative export', sha(path.read_bytes()))
    for key in ('raw', 'fde', 'cie', 'lsda'):
        check(canonical['guard'][key] == control['guard'][key], 'control changed ' + key)
    check([f[:3] for f in canonical['guard']['fields']] ==
          [f[:3] for f in control['guard']['fields']], 'control changed numeric fields')
    check(control['home_loc']['location'] == ['db/src/db_home.rs', 84, 13] and
          bytes.fromhex(control['message']['raw']) == b'\x1bdb_home contains db_bundle \xc0\0',
          'expected stale material')
    good = json.loads((HERE / 'review.json').read_bytes())
    bad = json.loads((HERE / 'negative-review.json').read_bytes())
    changed = [(l['offset'], l['class'], r['class']) for l, r in
               zip(good['fields'], bad['fields'], strict=True) if l != r]
    check(changed == [(0x2bf, 'data', 'other'), (0x2c6, 'location', 'position')],
          'classifier negative changed')
    img = Image(Path('artifacts/node/115/hl-node'), True)
    erase(img, 0xcc)
    bindings, names, placed, proof = predict(img, canonical)
    writer = bindings[0x5a]
    scan = Scan(img, canonical)
    # Same 48 bytes in the file on all trials. Change only one loader addend.
    def wrong_relocation(va, altered, action, label):
        before = img.got[va]
        try:
            img.got[va] = altered
            rejected(label, action)
        finally:
            img.got[va] = before
    for slot in (0, 24, 32, 40):
        wrong_relocation(writer + slot, img.got[writer+slot]+1, lambda: linked_writer(scan),
                         'shifted String method +' + str(slot))
    wrong_relocation(writer+24, img.got[writer+32], lambda: linked_writer(scan),
                     'write_char in write_str slot')
    cell = img.got[bindings[0x33]]
    wrong_relocation(cell, img.got[cell]+1, lambda: linked_config(scan), 'initializer pointer')
    wrong_relocation(bindings[0x33], cell+8, lambda: linked_config(scan), 'config slot')
    for key in ('message', 'home_loc'):
        alternate = canonical | {key: control[key]}
        rejected('recompiled ' + key, lambda: shard_data(Scan(img, alternate), writer))
    alt = copy.deepcopy(canonical)
    data = bytearray.fromhex(alt['pattern']['raw'])
    data[40] ^= 1
    alt['pattern']['raw'] = data.hex()
    rejected('damaged Pattern', lambda: linked_pattern(Scan(img, alt), writer))
    alt = copy.deepcopy(canonical)
    data = bytearray.fromhex(alt['config']['raw'])
    data[80] ^= 1
    alt['config']['raw'] = data.hex()
    rejected('wrong LazyLock state', lambda: linked_config(Scan(img, alt)))
    check(len(placed) == 825 and len(names) == 38 and proof['config']['address'] == hex(cell),
          hex(GUARD))
    print('PASS two genuine negative references and 11 corruption checks')


if __name__ == '__main__':
    main()
