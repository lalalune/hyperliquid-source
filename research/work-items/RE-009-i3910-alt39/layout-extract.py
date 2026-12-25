#!/usr/bin/env python3
"""Extract both TransactionWire codegen outcomes without a node input."""
from pathlib import Path
import json
import sys

from extract import extract, sha

out = {}
for name,n in [('original',644),('retained',637)]:
    payload = extract(Path(sys.argv[1])/name,'layout.o',{'drop':(n,('drop_in_place','TransactionWire'))})
    row = payload['roots']['drop']
    table = payload['sections'][row['relocations'][0][3]]
    print(name, 'compiler frame', row['object_frame'])
    print(name, 'fields', [(k,h,v) for k,h,v,_ in row['relocations']])
    print(name, 'switch', [(k,h,v) for k,h,v,_ in table['relocations']])
    out[name] = payload
buf = (json.dumps(out,sort_keys=True,indent=1)+'\n').encode()
Path(sys.argv[2]).write_bytes(buf)
print('layout.json',len(buf),sha(buf))
