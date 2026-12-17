#!/usr/bin/env python3
"""RE-004: auxiliary checks for the 0x420e860 packet (twin scan and negative-control comparison).

  checks.py twins            compare committed bodies.bin with every same-size .text FDE (relocation-masked)
  checks.py neg DEPS_DIR     list lookup bodies of a (negative-control) build and compare same-size ones
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('re004_spotql_census', HERE / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
START = 0x420e860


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
        if '2sl6lookup17h' not in f['symbol']:
            continue
        line = f'lookup body {f["size"]} B (target {len(tb)} B)'
        if f['size'] == len(tb):
            r = census.compare(f['body'], tb, f['relocations'])
            line += f' relocation_qualified {r["relocation_qualified"]} raw_equal_bytes {r["raw_equal_bytes"]}'
            line += f' non_relocation_difference_bytes {len(r["non_relocation_difference_offsets"])}'
        print(line)


if __name__ == '__main__':
    if sys.argv[1:2] == ['twins']:
        twins()
    elif sys.argv[1:2] == ['neg'] and len(sys.argv) == 3:
        neg(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
