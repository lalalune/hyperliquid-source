"""Compare independent rustc and GNU ld output to one complete #115 FDE."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
i = runpy.run_path(str(here.parent/'broadcaster-nested-errors/probe.py'))['i']
entry = 0x2277b70
refs = [
    ('got',0x64e4d08,[0x62,0xbb],None),
    ('key',0x25e8750,[0x6d],None),
    ('error',0x5f3c3c,[0xc9],b'expected tuple'),
]


def slot(file):
    import re
    rows=subprocess.check_output(['readelf','-Wr',file],text=True)
    assert re.search(r'^00000000064e4d08\s+0000000000000008 R_X86_64_RELATIVE\s+2eabb50$',rows,re.M)


slot('artifacts/node/115/hl-node')
def section(file, name):
    rows = subprocess.check_output(['objdump','-h',file],text=True).splitlines()
    row, = [r.split() for r in rows if len(r.split())>1 and r.split()[1]==name]
    size,va,_,off = (int(x,16) for x in row[2:6])
    return va, file.read_bytes()[off:off+size]


def dest(code, offset):
    return entry + offset + 4 + int.from_bytes(code[offset:offset+4],'little',signed=True)


def compare(directory):
    linked = directory/'placed.so'
    _,raw = section(directory/'variant.o','.text.address')
    va,body = section(linked,'.address')
    start,end = i.image.exact_fde(entry)
    target = i.code(start,end-start)
    assert va == start == entry and len(raw)==len(body)==len(target)==219
    assert body == target and raw != target
    slot(linked)
    assert section(linked,'.formatter')[0]==i.image.exact_fde(0x2eabb50)[0]==0x2eabb50
    va,caller=section(linked,'.body')
    assert va==0x22ec540 and len(caller)==234 and caller==i.code(va,234)
    assert caller[0x61]==0xe8 and va+0x66+int.from_bytes(caller[0x62:0x66],'little',signed=True)==entry
    dependencies=[]
    for name,addr,offsets,literal in refs:
        placed,data=section(linked,'.'+name)
        if name=='got':
            assert placed+0x50==addr
            dependencies.append(dict(label='formatter GOT',address=hex(addr),offsets=offsets,
                                     kind='relative relocation',resolved='0x2eabb50',helper_matched=False))
        assert placed+(80 if name=='got' else 0)==addr and all(dest(body,o)==addr for o in offsets)
        if directory.name == 'one':
            _,bad=section(directory/(hex(addr)+'.so'),'.address')
            delta=16
            assert len(bad)==len(target) and bad!=target
            assert all(dest(bad,o)==addr+delta for o in offsets)
            assert all(a==b or any(o<=j<o+4 for o in offsets)
                       for j,(a,b) in enumerate(zip(bad,target)))
        if name=='got':
            continue
        if literal:
            assert data==literal==i.code(addr,len(data))
        else:
            assert i.image.exact_fde(addr)[0]==addr
        dependencies.append(dict(label=name,address=hex(addr),offsets=offsets,
                                 kind='literal' if literal else 'helper',size=len(data),
                                 raw_equal=data==i.code(addr,len(data))))
    for j in range(len(body)):
        bad=bytearray(body)
        bad[j]^=1
        assert bad!=target
    sha=lambda data:hashlib.sha256(data).hexdigest()
    return dict(label='Address newtype string serializer',address=hex(entry),
                size=len(body),target_sha256=i.delayed.TARGET,dependency=True,
                source_sha256=sha((here/'address.rs').read_bytes()),body_sha256=sha(body),
                object_hex=raw.hex(),placed_hex=body.hex(),object_equal=raw==target,
                raw_equal=body==target,masked_bytes=0,relocations=dependencies,
                caller=hex(0x22ec5a1),corruptions_rejected=len(body))


first,second = [compare(Path(p)) for p in sys.argv[1:]]
assert first==second
print(json.dumps(first,indent=2))
