#!/usr/bin/env python3
"""gained.py WITHOUT WITH: which first-party functions equal #115 outside operands only with jemalloc linked.

Reads the `thin-lto` and `thin-lto-jemalloc` runs of RE-002-i3929-linked-bodies-rerun/records.json and the two
unstripped builds they were measured on. Prints the counts, how many gained functions read a `_rjem_` .got slot
themselves, and how many exist by name in the build without jemalloc.
"""
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify  # noqa: E402

RUNS = json.loads((verify.HERE.parent / 'RE-002-i3929-linked-bodies-rerun/records.json').read_text())['runs']


def plain(symbol):
    return re.sub(r'17h[0-9a-f]{16}E.*', 'E', re.sub(r'\.llvm.*', '', symbol))


def hits(label, elf, consistent):
    if RUNS[label]['sha256'] != elf.sha256:
        raise ValueError(f'{label} was measured on another build')
    out = {}
    for row in RUNS[label]['first_party_hits']:
        if row['consistent_targets'] or not consistent:
            out.setdefault(plain(row['symbol']), row)
    return out


def main():
    lb = verify.load()
    without, built = lb.Elf(sys.argv[1]), lb.Elf(sys.argv[2])
    symbols = built.symbols()
    slots = {w for w, (k, x) in built.slot.items() if k == 'address' and symbols.get(x, '').startswith('_rjem_')}
    places = {}
    for a, name in symbols.items():
        places.setdefault(plain(name), []).append(a)

    def reads(a):
        code = built.body(a)
        return any(a + i + 4 + struct.unpack_from('<i', code, i)[0] in slots for i in range(len(code) - 3))

    for label, consistent in (('equal outside operands', False), ('references correspond', True)):
        old, new = hits('thin-lto', without, consistent), hits('thin-lto-jemalloc', built, consistent)
        gained = sorted(set(new) - set(old), key=lambda k: -new[k]['size'])
        print(f'{label}: {len(old)} names without, {len(new)} with jemalloc; lost {sorted(set(old) - set(new))}')
        if consistent:
            continue
        direct = [k for k in gained if any(built.fdes.get(a) == new[k]['size'] and reads(a) for a in places.get(k, []))]
        known = {plain(name) for name in without.symbols().values()}
        print(f'gained {len(gained)} names, {sum(new[k]["size"] for k in gained)} bytes; {len(direct)} read an allocator slot; '
              f'{sum(k in known for k in gained)} exist in the build without jemalloc')
        for k in gained[:12]:
            print(f'  {new[k]["size"]:6} B  #115 {new[k]["first_target"]}  {k}')


if __name__ == '__main__':
    main()
