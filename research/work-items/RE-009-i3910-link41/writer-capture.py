#!/usr/bin/env python3
"""Read the owned and borrowed MessagePack serializer probes without linking them into the node."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from unwind_compare_115 import Object, require


def extract(folder):
    out = {}
    for path in sorted(folder.glob('writer.writer.*.rcgu.o')):
        obj = Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            symbol = names[0]
            if not any(name in symbol for name in ('writer5owned','writer8borrowed',
                                                    'write_bin_len','15serialize_bytes')):
                continue
            fields = [[k-off,kind,add,obj.symbol(sym)] for k,(kind,sym,add) in
                      sorted(obj.relocations(sec).items()) if off <= k < off+size]
            body, _ = obj.body(sec,off,size)
            require(symbol not in out and all(body[k:k+4]==bytes(4) for k,*_ in fields),
                    'writer unplaced fields')
            out[symbol] = dict(fields=fields,raw=body.hex(),object_sha256=sha256(obj.data).hexdigest())
    require(sum('write_bin_len' in k for k in out)==2,'two writer shapes')
    return out


results = dict(zip(('rmp14_u1','rmp14_u16','rmp15_u16'),map(extract,map(Path,sys.argv[1:]))))
print(json.dumps(results,indent=1,sort_keys=True))
