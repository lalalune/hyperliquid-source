"""Link the Rust key collector and filter from callee placements."""
import sys
import json
import struct
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parents[1]/'RE-010-i3919-exchange-begin-block-keyset-collect'))
import verify as probe

img = probe.load_image(expected=probe.TARGET)
print('RE-010 #3919 Linux x86-64 node #115',probe.TARGET)
probe.WORK = Path(sys.argv[1]).resolve()
rebuilt = probe.build('collector')
prior = json.loads((probe.HERE/'bindings.json').read_text())['records']
builder, = [bytes.fromhex(line.split()[1]) for line in
            (here.parent/'key-builders/offline.log').read_text().splitlines()
            if line.startswith('linked ') and len(line.split()) == 2 and
            sha256(bytes.fromhex(line.split()[1])).hexdigest() ==
            '06ac1280813f4506e698578c70b520c4354f8d144a6938319a577b1705edd49d']
got = img.named['.got']
slots = {a:v for a,v in img.relative().items()
         if got['address'] <= a < got['address']+got['size']}
for f, rec in reversed(list(zip(probe.FUNCS,prior,strict=True))):
    va, end = img.exact_fde(f['start'])
    raw, rows = rebuilt[f['marker']]
    assert end == f['end'] and end-va == len(raw)
    assert sha256(raw).hexdigest() == rec['source_body_sha256']
    target = probe.read(img,va,len(raw))
    print('FDE',hex(va),hex(end),f['name'])
    linked = bytearray(raw)
    assert [r[0] for r in rows] == sorted(f['fields'])
    for off,kind,add,sym in rows:
        want,role = f['fields'][off]
        assert kind == want and add == -4 and probe.SYMBOL[role] in sym
        dest, label = probe.CODE[role]
        if role == 'bulk_build':
            assert builder == probe.read(img,dest,len(builder))
        if role != '_Unwind_Resume':
            start, stop = img.exact_fde(dest)
            print('callee',label,hex(start),hex(stop),sha256(probe.read(img,start,stop-start)).hexdigest())
        else:
            assert probe.read(img,dest,2)==b'\xff\x25'
        if kind == probe.GOT:
            dest, = [a for a,v in slots.items() if v==dest]
        print(hex(va+off),kind,add,sym,role,hex(dest))
        struct.pack_into('<i',linked,off,dest+add-va-off)
    print('raw',raw.hex())
    print('target',target.hex())
    print('linked',linked.hex())
    assert linked == target
    print('equal raw / placed / size',sum(a==b for a,b in zip(raw,target)),len(linked),len(target))
    for off,kind,add,sym in rows:
        bad = bytearray(linked)
        bad[off] ^= 8 if kind == probe.GOT else 1
        assert bad != target
    print('rejected displacement mutations',len(rows))
