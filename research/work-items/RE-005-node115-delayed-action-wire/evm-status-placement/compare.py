"""Compare independent rustc and GNU ld output to one complete #115 FDE."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
i = runpy.run_path(str(here.parent/'broadcaster-nested-errors/probe.py'))['i']
entry = 0x298c640
refs = [
    ('cache',0x64dfa60,0x46,0x6500098),
    ('table',0x455d40,0x69,None),
    ('binary',0x25e8220,0xc0,None),
    ('detect',0x64dfa68,0xd5,0x5cadd50),
    ('accelerated',0x2a31790,0xf5,None),
    ('key',0x25e8750,0x107,None),
]


def slots(file):
    import re
    rows=subprocess.check_output(['readelf','-Wr',file],text=True)
    for name,addr,offset,pointer in refs:
        if pointer:
            assert re.search(rf'^{addr:016x}\s+0000000000000008 R_X86_64_RELATIVE\s+{pointer:x}$',rows,re.M)


slots('artifacts/node/115/hl-node')
def section(file, name):
    rows = subprocess.check_output(['objdump','-h',file],text=True).splitlines()
    row, = [r.split() for r in rows if len(r.split())>1 and r.split()[1]==name]
    size,va,_,off = (int(x,16) for x in row[2:6])
    return va, file.read_bytes()[off:off+size]


def dest(code, offset):
    return entry + offset + 4 + int.from_bytes(code[offset:offset+4],'little',signed=True)


def compare(directory):
    linked = directory/'placed.so'
    _,raw = section(directory/'variant.o','.text.evm')
    va,body = section(linked,'.evm')
    start,end = i.image.exact_fde(entry)
    target = i.code(start,end-start)
    assert va == start == entry and len(raw)==len(body)==len(target)==299
    assert body == target and raw != target
    slots(linked)
    va,caller=section(linked,'.body')
    assert va==0x22ec540 and len(caller)==234 and caller==i.code(va,234)
    assert caller[0xa5]==0xe8 and va+0xaa+int.from_bytes(caller[0xa6:0xaa],'little',signed=True)==entry
    va,x=section(linked,'.xgetbv')
    assert va==0x5cae3e0 and len(x)==13 and x==i.code(va,13)
    dependencies=[]
    for name,addr,o,pointer in refs:
        placed,data=section(linked,'.'+name)
        assert placed==(pointer or addr) and dest(body,o)==addr
        if name=='table':
            assert data==b'0123456789abcdef'==i.code(addr,16)
        elif name!='cache':
            a,z=i.image.exact_fde(placed)
            assert a==placed
            if name=='detect':
                assert len(data)==z-a and data==i.code(a,z-a)
        dependencies.append(dict(label=name,address=hex(addr),offsets=[o],
                                 kind='GOT' if pointer else 'literal' if name=='table' else 'helper',
                                 resolved=hex(placed),size=len(data),
                                 raw_equal=None if name=='cache' else data==i.code(placed,len(data))))
    if directory.name=='one':
        for group in ('table','binary','got','accelerated','key'):
            _,bad=section(directory/(group+'.so'),'.evm')
            assert len(bad)==len(body) and bad!=body
            for name,addr,o,pointer in refs:
                assert dest(bad,o)==addr+(16 if group==('got' if pointer else name) else 0)
    for j in range(len(body)):
        bad=bytearray(body)
        bad[j]^=1
        assert bad!=target
    sha=lambda data:hashlib.sha256(data).hexdigest()
    return dict(label='Evm broadcaster fixed 32-byte serializer',address=hex(entry),
                size=len(body),target_sha256=i.delayed.TARGET,dependency=True,
                source_sha256=sha((here/'joined.rs').read_bytes()),body_sha256=sha(body),
                object_hex=raw.hex(),placed_hex=body.hex(),object_equal=raw==target,
                raw_equal=body==target,masked_bytes=0,relocations=dependencies,
                caller=hex(0x22ec5e5),corruptions_rejected=len(body))


first,second = [compare(Path(p)) for p in sys.argv[1:]]
assert first==second
print(json.dumps(first,indent=2))
