#!/usr/bin/env python3
"""Print where each code relocation of the credited body points in node #115, with the probe symbol it stands for.

callees.py OBJDIRS (comma-separated, as for census.py --rebuild)
"""
import hashlib, importlib.util, json, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', HERE / 'census.py')
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)
C = K.C

t = C.Target()
doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
for w in doc['windows']:
    for p in C.objects(sys.argv[1], doc['crate']):
        obj = C.Obj(p)
        for name, body, rel, *_ in obj.funcs:
            if hashlib.sha256(body).hexdigest() != w['body_sha256']:
                continue
            for off, kind, sym, addend in rel:
                field = struct.unpack('<i', t.read(w['start'] + off, 4))[0]
                dest = w['start'] + off + 4 + field
                if kind in C.GOT:
                    dest = t.rel.get(dest - 4 - addend, dest)
                text = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
                label = subprocess.run(['c++filt'], input=text, capture_output=True, text=True).stdout.strip()
                print(f"0x{w['start'] + off:x}", kind, f'0x{dest:x}', label[:120])
            break
        else:
            continue
        break
