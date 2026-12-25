"""MIT. RE-008 #3926. Resolve compiler caller metadata through both LEAs."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

p = Path(__file__).parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    b = runpy.run_path(str(p/'quorum-selection-callees/check.py'))
print('RE-008 #3926',b['old']['ctx']['digest'])
w, read, refs = (b[k] for k in ('w','read','refs'))
src = (Path(__file__).parent/'validator_stakes.rs').read_bytes()
assert src == (w/'node/src/consensus/validator_stakes.rs').read_bytes()
print('validator_stakes.rs',b['sha'](src))
objects = b['archive']('location')
total = b['selection'](objects)
assert b['find'](objects,total)[1].data_size == 369
rule = 0x4d3e1a0
path = 0x44ae86
name = b['old']['bindings'][rule]
dyn = b['old']['ctx']['elf'].get_section_by_name('.rela.dyn')
records = {}
seen = {}


def match(at, data):
    if at in seen:
        assert data == seen[at]
        return
    actual = read(at,len(data))
    assert data == actual
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        assert bad != actual
    print(hex(at),len(data),data.hex())
    seen[at] = data


def location(archive, offset):
    obj, sec, _ = b['find'](archive,name)
    key, = [label for i,t,label,a in refs(obj,sec.name) if (i,t,a)==(offset,2,-4)]
    loc = obj.get_section_by_name(key)
    assert loc.data_size == 24
    print(offset,key,loc.data().hex())
    return obj,loc


for off, dst, line in [(110,0x649cd70,30),(310,0x649cd58,26)]:
    _, old = location(b['objects'],off)
    assert old.data() != read(dst,24)
    obj, loc = location(objects,off)
    ptr, = refs(obj,loc.name)
    assert ptr[:2] == (0,1)
    pool = obj.get_section_by_name(ptr[2])
    assert ptr[3]>=0
    zero,n,row,col = struct.unpack('<QQII',loc.data())
    assert (zero,n,row,col)==(0,38,line,15)
    assert src.splitlines()[row-1][col-1:].startswith(b'sat_sum(')
    text = pool.data()[ptr[3]:ptr[3]+n]
    print('source pointer',ptr,text)
    assert text==b'node/src/consensus/validator_stakes.rs'
    match(path,text)
    match(dst,loc.data())
    records[dst] = loc.data()
    j, = [i for i,r in enumerate(dyn.iter_relocations()) if r['r_offset']==dst]
    assert dyn['sh_entsize']==24
    match(dyn['sh_addr']+24*j,struct.pack('<QQq',dst,8,path))
    lea = read(rule+off-3,7)
    assert lea[:3]==bytes.fromhex('488d35')
    assert rule+off+4+int.from_bytes(lea[3:],'little',signed=True)==dst
    print('RSI',hex(rule+off-3),lea.hex(),hex(dst))

assert all(records[a]!=read(b,24) for a,b in [(0x649cd70,0x649cd58),(0x649cd58,0x649cd70)])
print('both swaps rejected, unique data and flips',sum(map(len,seen.values())))
