#!/usr/bin/env python3
"""Extract the two independently compiled ValueWriteError Display functions."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from unwind_compare_115 import Object, require


def extract(path):
    data = path.read_bytes()
    obj = Object(data)
    names, sh, start, n = next(entry for entry in obj.functions()
                              if any('ValueWriteError' in name and 'Display' in name for name in entry[0]))
    raw, _ = obj.body(sh, start, n)
    refs = []
    for k, (kind, symbol, add) in sorted(obj.relocations(sh).items()):
        if not (start <= k < start+n):
            continue
        refs.append([k-start, kind, add, obj.symbol(symbol)])
        if kind == 2:
            _, _, section, v, _ = obj.syms[symbol]
            literal = obj.section(section)[v+add+4:v+add+4+48]
    require(len(literal) == 48, 'formatter literal')
    frame = obj.frame(sh, start)
    return dict(name=names[0], object_sha256=sha256(data).hexdigest(), fields=refs, raw=raw.hex(),
                literal=literal.decode(), frame={k: (v.hex() if type(v) is bytes else v)
                    for k, v in frame.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')})


base = Path(sys.argv[1])
thin, = sorted(base.glob('encoder.encoder.*rcgu.o'))
result = dict(plain=extract(base/'display.o'), thin=extract(thin))
print(json.dumps(result, indent=1, sort_keys=True))
