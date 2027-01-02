"""Negative controls for the Rust build and the independent relocation replay."""
import argparse
from copy import copy, deepcopy
from pathlib import Path

import verify as v
from byte_progress import require


def refused(fn, *args):
    try:
        fn(*args)
    except (KeyError, ValueError):
        return
    raise ValueError(f'{fn.__name__} accepted a corrupted input')


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--control-objects', type=Path, help='release/deps built with --control')
    args = p.parse_args()
    original = v.uw.load_target()
    altered = copy(original)
    altered.data = bytearray(original.data)
    # Work on a copy *after* authenticating the original. No byte of any of these five
    # functions survives for the layout resolver to consult, even accidentally.
    for a in v.START.values():
        off = original._offset('.text', a)
        n = original.fdes[a]['end'] - a
        altered.data[off:off + n] = b'\xcc' * n
    layout = v.Layout(altered, v.START)
    variants = v.extract(args.control_objects) if args.control_objects else {}
    count = nfields = 0
    for name, (body, obj) in v.saved().items():
        a, rels = v.START[name], obj['relocations']
        target = original.body(a, len(body))
        linked, _ = v.placed(layout, a, body, rels)
        v.compare(body, target, linked, rels)
        for pos in range(len(target)):
            changed = bytearray(target)
            changed[pos] ^= 1
            refused(v.compare, body, changed, linked, rels)
            count += 1
        for idx, r in enumerate(rels):
            bad = list(rels)
            bad[idx] = dict(r, offset=r['offset'] + 1)
            refused(v.placed, layout, a, body, bad)
            bad[idx] = dict(r, addend=-3)
            refused(v.placed, layout, a, body, bad)
            nfields += 1
        if name == 'tmp_path':
            table, loc = [r for r in rels if 'pointers' in r]
            bad = deepcopy(table)
            bad['pointers'].reverse()
            refused(layout.resolve, bad)
            bad = deepcopy(loc)
            bad['pointers'][0]['file'] = 'other.rs'
            refused(layout.resolve, bad)
        if name == 'copy_dir_with_options':
            link = next(r for r in rels if r.get('data_hex') == b'-al'.hex())
            refused(layout.resolve, dict(link, data_hex=b'-$?'.hex() + 'ff' * 60))
            swapped = deepcopy(rels)
            for r in swapped:
                if r.get('data_hex') == b'-al'.hex():
                    r['data_hex'] = b'-R'.hex()
            result, _ = v.placed(layout, a, body, swapped)
            refused(v.compare, body, target, result, swapped)
        if variants:
            candidate, _ = variants[name]
            require(len(candidate) != len(target), f'unexpected equal control extent in {name}')
            print(f'{name} control extent {len(candidate)} vs {len(target)}, '
                  f'sha256 {v.digest(candidate)}')
    print(f'PASS placement with all five target bodies erased, {count} one-byte corruptions, '
          f'{nfields} offset and {nfields} addend corruptions rejected')
    print('PASS swapped Once callbacks, wrong Location path, absent literal and -al to -R rejected')


if __name__ == '__main__':
    main()
