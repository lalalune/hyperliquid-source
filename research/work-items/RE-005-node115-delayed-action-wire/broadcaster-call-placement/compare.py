"""Only read bytes. GNU ld resolves all three compiler relocations."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from probe import i, here, entry


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(file, name):
    rows = subprocess.check_output(['objdump','-h',file],text=True).splitlines()
    row, = [r.split() for r in rows if len(r.split())>1 and r.split()[1]==name]
    size,va,_,off = (int(x,16) for x in row[2:6])
    return va, file.read_bytes()[off:off+size]


def destination(code, offset):
    return entry+offset+4+int.from_bytes(code[offset:offset+4],'little',signed=True)


def compare(directory):
    obj,linked = directory/'bridge.o',directory/'placed.so'
    _,raw = section(obj,'.text.broadcaster')
    va,body = section(linked,'.body')
    start,end = i.image.exact_fde(entry)
    target = i.code(start,end-start)
    assert va == start == entry and len(raw)==len(body)==len(target)==92
    assert body == target and raw != target
    refs=[]
    for offset,name,addr in [(20,'literal',0x5f6ec5),(36,'key',0x25e8750),(61,'variant',0x22ec540)]:
        placed,data=section(linked,'.'+name)
        assert placed == destination(body,offset) == addr
        if directory.name == 'one':
            _, shifted = section(directory/(hex(addr)+'.so'),'.body')
            assert destination(shifted,offset)==addr+16
            assert shifted!=target and shifted[:offset]==target[:offset]
            assert shifted[offset+4:]==target[offset+4:]
        if name=='literal':
            assert data == i.code(addr,11) == b'broadcaster'
        else:
            assert i.image.exact_fde(addr)[0]==addr
        refs.append(dict(offset=offset,label=name,address=hex(addr),dependency=name!='literal',
                         size=len(data),raw_equal=data==i.code(addr,len(data))))
    assert i.code(0x2755c23,1)==b'\xe8'
    assert 0x2755c28+int.from_bytes(i.code(0x2755c24,4),'little',signed=True)==entry
    for k in range(len(body)):
        bad = bytearray(body)
        bad[k]^=1
        assert bad != target
    return dict(label='borrowed delayed broadcaster field',address=hex(entry),size=len(body),
                target_sha256=i.delayed.TARGET,source_sha256=sha((here/'bridge.rs').read_bytes()),
                body_sha256=sha(body),object_hex=raw.hex(),placed_hex=body.hex(),
                object_equal=raw==target,raw_equal=body==target,masked_bytes=0,
                dependency=False,relocations=refs,corruptions_rejected=len(body))


first,second = [compare(Path(p)) for p in sys.argv[1:]]
assert first==second
print(json.dumps(first,indent=2))
