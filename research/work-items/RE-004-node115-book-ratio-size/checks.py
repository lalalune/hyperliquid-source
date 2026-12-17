#!/usr/bin/env python3
"""RE-004: auxiliary checks for the 0x38b7060 packet (twin scan and negative-control comparison).

  checks.py twins            compare committed bodies.bin with every same-size .text FDE (relocation-masked)
  checks.py rodata           decode the f64 .rodata constants the body loads (clamp bounds, 1e-15, 2^64, 2^63)
  checks.py neg DEPS_DIR     list scaled bodies of a (negative-control) build and compare same-size ones
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('re004_bkratio_census', HERE / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
START = 0x38b7060


def twins():
    doc = json.loads((HERE / 'windows.json').read_text(encoding='utf-8'))
    body = (HERE / 'bodies.bin').read_bytes()
    rels = doc['relocations'][0]
    data, text, fde_end = census.load_target()
    size = len(body)
    hits, n = [], 0
    for s, e in sorted(fde_end.items()):
        if e - s != size:
            continue
        n += 1
        if census.compare(body, census.tbytes(data, text, s, e), rels)['relocation_qualified']:
            hits.append(hex(s))
    print(f'{size}-byte FDEs scanned', n, 'relocation-qualified', hits)


def neg(deps):
    data, text, fde_end = census.load_target()
    tb = census.tbytes(data, text, START, fde_end[START])
    for f in census.load_compiled_funcs(Path(deps)):
        if '2br6scaled17h' not in f['symbol']:
            continue
        line = f'scaled body {f["size"]} B (target {len(tb)} B)'
        if f['size'] == len(tb):
            r = census.compare(f['body'], tb, f['relocations'])
            line += f' relocation_qualified {r["relocation_qualified"]} raw_equal_bytes {r["raw_equal_bytes"]}'
            line += f' non_relocation_difference_bytes {len(r["non_relocation_difference_offsets"])}'
        print(line)


def rodata():
    import struct
    data, text, fde_end = census.load_target()
    want = {0x458dc8: -1.0, 0x4592b0: 1.0, 0x459ba0: 1e-15, 0x459090: 18446744073709551616.0, 0x459360: 9223372036854775808.0}
    for va, v in sorted(want.items()):
        off = None
        for s in census.sections(data):
            if s['name'] == '.rodata' and s['address'] <= va and va + 8 <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
        if off is None:
            raise SystemExit('could not map %#x to a .rodata file offset' % va)
        got = struct.unpack_from('<d', data, off)[0]
        print('%#x .rodata f64 %r equals expected %r: %s' % (va, got, v, got == v))


if __name__ == '__main__':
    if sys.argv[1:2] == ['twins']:
        twins()
    elif sys.argv[1:2] == ['rodata']:
        rodata()
    elif sys.argv[1:2] == ['neg'] and len(sys.argv) == 3:
        neg(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
