"""Place the two filtered Vec specializations and their shared predicate."""
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

family = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(family/'long-key-sort'), str(family.parent/'RE-001-node115-alloc-keyset-filter-collect')]
from compare import digest, edge, img, raw, report, unique_slot
import build

print('RE-010 #3919 node #115', digest)
functions = {}
for obj in sorted((Path(sys.argv[1])/'release/deps').glob('p05_keyset_collect-*.p05_keyset_collect-*-cgu.*.rcgu.o.rcgu.o')):
    functions.update(build.base.obj_functions(obj, 'keys_a0E'))
vec, find = json.loads((build.HERE/'bodies.json').read_text())['bodies']
for rec, probe in zip((vec,find),build.PROBES,strict=True):
    rec["symbol"], = [name for name in functions if all(token in name for token in probe["tokens"])]
bindings = {
    find['symbol']: (4, 0x543ee50),
    'btree3map': (4, 0x51347f0),
    'do_reserve_and_handle': (4, 0x5963a10),
    '_Unwind_Resume': (4, 0x63f0a50),
    '_rjem_malloc': (9, 0x6355830),
    '_rjem_sdallocx': (9, 0x635de30),
    '12handle_error': (9, 0x141e264),
}
for site, dest in [(0x54b79fb,0x5346dd0),(0x5346e12,0x5b89b80),(0x5348ed2,0x5b6fa00)]:
    edge(site,dest)
for rec, va in [(find,0x543ee50),(vec,0x5b89b80),(vec,0x5b6fa00)]:
    data, rows = functions[rec['symbol']]
    assert sha256(data).hexdigest() == rec['body_sha256'] and len(rows) == len(rec['relocations'])
    print('object',rec['symbol'],rec['body_sha256'])
    linked = bytearray(data)
    for row in rows:
        sym = row['symbol']
        (kind, dest), = [v for k,v in bindings.items() if k in sym]
        off = row['offset']
        assert (row['kind'],row['addend'],row['width']) == (kind,-4,4)
        if sym == '_Unwind_Resume':
            assert raw(dest,2) == b'\xff\x25'
        else:
            start,end = img.exact_fde(dest)
            print('callee',hex(start),hex(end),sha256(raw(start,end-start)).hexdigest())
        address = unique_slot(dest) if kind == 9 else dest
        print(hex(va+off),kind,sym,hex(address))
        struct.pack_into('<i',linked,off,address-va-off-4)
    report(va,data,linked,data)
    for row in rows:
        bad = linked.copy()
        off = row['offset']
        bad[off] ^= 8 if row['kind']==9 else 1
        assert bad != raw(va,len(data))
    print('rejected operand changes',len(rows))
