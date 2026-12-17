"""Compare independent rustc and GNU ld output to one complete #115 FDE."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
i = runpy.run_path(str(here.parent/'broadcaster-nested-errors/probe.py'))['i']
entry = 0x22ec540
refs = [
    ('map',0x25e7670,[0x24,0x74],None),
    ('key',0x25e8750,[0x42,0x92],None),
    ('address',0x2277b70,[0x62],None),
    ('evm',0x298c640,[0xa6],None),
    ('evm_name',0x5eac0a,[0x85],b'Evm'),
    ('broadcaster_name',0x5eac0d,[0x35],b'Broadcaster'),
    ('type_name',0x5ed201,[0x4f],b'Address'),
]


def section(file, name):
    rows = subprocess.check_output(['objdump','-h',file],text=True).splitlines()
    row, = [r.split() for r in rows if len(r.split())>1 and r.split()[1]==name]
    size,va,_,off = (int(x,16) for x in row[2:6])
    return va, file.read_bytes()[off:off+size]


def dest(code, offset):
    return entry + offset + 4 + int.from_bytes(code[offset:offset+4],'little',signed=True)


def compare(directory):
    linked = directory/'placed.so'
    _,raw = section(directory/'variant.o','.text.variant')
    va,body = section(linked,'.body')
    start,end = i.image.exact_fde(entry)
    target = i.code(start,end-start)
    assert va == start == entry and len(raw)==len(body)==len(target)==234
    assert body == target and raw != target
    caller = i.code(0x282f5ac,5)
    assert caller[0]==0xe9 and 0x282f5b1+int.from_bytes(caller[1:],'little',signed=True)==entry
    dependencies=[]
    for name,addr,offsets,literal in refs:
        placed,data=section(linked,'.'+name)
        assert placed==addr and all(dest(body,o)==addr for o in offsets)
        if directory.name == 'one':
            _,bad=section(directory/(hex(addr)+'.so'),'.body')
            delta=-16 if name=='evm_name' else 16
            assert len(bad)==len(target) and bad!=target
            assert all(dest(bad,o)==addr+delta for o in offsets)
            assert all(a==b or any(o<=j<o+4 for o in offsets)
                       for j,(a,b) in enumerate(zip(bad,target)))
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
    return dict(label='borrowed delayed broadcaster variant',address=hex(entry),
                size=len(body),target_sha256=i.delayed.TARGET,dependency=False,
                source_sha256=sha((here/'variant.rs').read_bytes()),body_sha256=sha(body),
                object_hex=raw.hex(),placed_hex=body.hex(),object_equal=raw==target,
                raw_equal=body==target,masked_bytes=0,relocations=dependencies,
                caller=hex(0x282f5ac),corruptions_rejected=len(body))


first,second = [compare(Path(p)) for p in sys.argv[1:]]
assert first==second
print(json.dumps(first,indent=2))
