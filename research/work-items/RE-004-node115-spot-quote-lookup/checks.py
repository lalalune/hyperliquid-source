#!/usr/bin/env python3
"""RE-004: auxiliary checks for the 0x420e860 / 0x420eaa0 packet (twin scan and negative-control comparison).

  checks.py twins            compare committed bodies.bin with every same-size .text FDE (relocation-masked)
  checks.py neg DEPS_DIR     list lookup, reset and new_rec bodies of a (negative-control) build and compare same-size ones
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
RESET = 0x420eaa0
REC = 0x420e760


def twins():
    doc = json.loads((HERE / 'windows.json').read_text(encoding='utf-8'))
    blob = (HERE / 'bodies.bin').read_bytes()
    data, text, fde_end = census.load_target()
    for idx, w in enumerate(doc['windows']):
        size = w['end'] - w['start']
        body = blob[w['source']['offset']:w['source']['offset'] + size]
        rels = doc['relocations'][idx]
        hits, n = [], 0
        for s, e in sorted(fde_end.items()):
            if e - s != size:
                continue
            n += 1
            if census.compare(body, census.tbytes(data, text, s, e), rels)['relocation_qualified']:
                hits.append(hex(s))
        print(f'{w["start"]:#x}: {size}-byte FDEs scanned', n, 'relocation-qualified', hits)


def neg(deps):
    data, text, fde_end = census.load_target()
    for start, sym, name in ((START, '2sl6lookup17h', 'lookup'), (RESET, '2sl5reset17h', 'reset'), (REC, '2sl7new_rec17h', 'new_rec')):
        tb = census.tbytes(data, text, start, fde_end[start])
        for f in census.load_compiled_funcs(Path(deps)):
            if sym not in f['symbol']:
                continue
            line = f'{name} body {f["size"]} B (target {len(tb)} B)'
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
