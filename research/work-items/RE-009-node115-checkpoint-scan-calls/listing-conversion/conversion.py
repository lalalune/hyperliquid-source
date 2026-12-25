"""RE-009. Conversion stack cleanup, installed method table and receivers."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'listing-frames'))
from compare_listing import (Object, capture, compare, body, read, resolve,
                             DROPS, IO, LAZY, RESUME, PANIC)

TABLE = 0x63fa3a8
CTOR = 0x14cc070
STACK = 0x14c5540
FROM = 0x14cc980
SPECS = {
    FROM: ('4from17', [('Backtrace7capture',0x64e00b8), ('9construct17',CTOR),
                       IO,RESUME,PANIC]),
    CTOR: ('9construct17', [('anon.',TABLE),('_rjem_malloc',0x64df480),
                            ('handle_alloc_error',0x64df490),
                            ('74drop_in_place',STACK),RESUME,PANIC]),
    STACK: ('74drop_in_place$LT$anyhow..error..ErrorImpl', [LAZY,IO,IO,RESUME,PANIC]),
}
METHODS = {
    0x14cb850: DROPS[0x14cb850],
    0x14cb640: ('10object_ref17',[('anon.',0x63f8f58)]),
    0x14cb900: ('12object_boxed17',[('anon.',0x63f9c18)]),
    0x14cbc30: ('15object_downcast17',[('type',0x451540)]),
    0x14cbce0: DROPS[0x14cbce0],
    0x14cb8c0: ('12no_backtrace17',[]),
}


def extract(folder):
    objects = [Object(p.read_bytes()) for p in Path(folder).glob('listing.listing*rcgu.o')]
    [(obj,ctor)] = [(o,s) for o in objects for s,(name,_,_) in o.functions.items()
                    if '9construct17' in name and 'anyhow' in name]
    off,k,a,(_,table,value) = list(obj.edges(ctor))[0]
    assert (off,k,a,value) == (8,2,-4,0)
    assert obj.data[table] == bytes(48)
    rows = []
    for i,((p,k,a,(label,sec,value)),(va,(key,roles))) in enumerate(
            zip(obj.edges(table),METHODS.items(),strict=True)):
        assert (p,k,a,value) == (8*i,1,0,0)
        name,raw,rels = obj.functions[sec]
        assert label == name and key in name
        code = bytearray(raw)
        constant = None
        for (n,t,b,(_,data,v)),(role,dst) in zip(obj.edges(sec),roles,strict=True):
            assert (n,t,b) in rels and b == -4 and raw[n:n+4] == bytes(4)
            assert t == (2 if role in ('anon.','type') else 9 if dst >= 0x6400000 else 4)
            struct.pack_into('<i',code,n,dst-va-n-4)
            if role == 'type':
                constant = obj.data[data][v:v+16]
                assert len(constant) == 16
        rows.append((p,name,raw,rels,bytes(code),constant))
    return rows


node = capture()
rel = node.relative()
for slot,dest in [(0x64df480,0x6355830),(0x64df490,0x141e251),(0x64e00b8,0x5c8afb0)]:
    assert rel[slot] == dest
    print(hex(slot),'->',hex(dest))
assert resolve(body(node,0x1501290),0x1501290,188) == FROM
compare(node,SPECS)
rows = extract(sys.argv[1])
assert rows == extract(sys.argv[2])
linked = bytearray(48)
target = b''.join(struct.pack('<Q',rel[TABLE+p]) for p in range(0,48,8))
for (p,name,raw,rels,code,constant),va in zip(rows,METHODS,strict=True):
    struct.pack_into('<Q',linked,p,va)
    assert code == body(node,va)
    print(p,name,hex(va),raw.hex(),rels,code.hex())
    if constant:
        assert constant == read(node,0x451540,16)
        assert constant != read(node,0x4511e0,16)
        print('downcast',constant.hex(),'boxed',read(node,0x4511e0,16).hex())
assert linked == target
print('resolved table',hex(TABLE),target.hex())
for i in range(6):
    bad = bytearray(target)
    struct.pack_into('<Q',bad,8*i,list(METHODS)[(i+1)%6])
    assert bad != linked
print('six adjacent receiver substitutions rejected')
