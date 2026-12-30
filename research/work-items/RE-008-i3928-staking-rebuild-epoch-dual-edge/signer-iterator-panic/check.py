"""MIT. RE-008 #3928. Follow the two iterator diagnostics in the signer build."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
prior = here.parent/'signer-error-dispatch'
with contextlib.redirect_stdout(io.StringIO()) as log:
    v = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
node = v['node']
print('RE-008 #3928 #115', v['old']['DIGEST'])

def compare(title, addr, source):
    target = node.read(addr, len(source))
    print(title, hex(addr), 'source', source.hex(), 'target', target.hex())
    assert source == target and source != target[:-1]
    for pos in range(len(source)):
        bad = bytearray(target)
        bad[pos] ^= 1
        assert bad != source

def section(obj, name):
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec['sh_size']
    return sec

def slot(addr, expected):
    assert node.relative(addr) == expected
    print('RELATIVE', hex(addr), '->', hex(expected))

def placed(raw, start, fields):
    out = bytearray(raw)
    for pos, dest in fields:
        assert out[pos:pos+4] == bytes(4)
        struct.pack_into('<i', out, pos, dest-start-pos-4)
    return out

raw, refs, obj, _ = v['body'](v['names'][2])
start, length = v['ranges']['iterator']
assert (start, length) == (0x37c5530,553)
unwrap = refs[1][3]
assert 'option13unwrap_failed' in unwrap
file_symbols = set()
for i,(addr,line,col) in enumerate([(0x646ebd8,534,47),(0x646aa60,161,36)]):
    p = 526 + 15*i
    name = refs[2*i][3]
    assert refs[2*i:2*i+2] == [(p,2,-4,name),(p+6,9,-4,unwrap)]
    sec = section(obj, name)
    location = sec.data()
    assert struct.unpack('<QQII', location) == (0,95,line,col)
    compare('Location',addr,location)
    (offset,kind,add,symbol), = v['relocs'](obj,sec.name)
    assert (offset,kind,add)==(0,1,0)
    file_symbols.add(symbol)
    slot(addr,0x43a956)
    print(hex(start+p-3),name,'line',line,'column',col)
assert len(file_symbols)==1
path = section(obj,file_symbols.pop()).data()
print(len(path),path)
assert len(path)==96 and path.endswith(b'/alloc/src/collections/btree/navigate.rs\0')
compare(path[:-1].decode(),0x43a956,path)
print('iterator object tail',raw[523:].hex())
tail = placed(raw,start,[(526,0x646ebd8),(532,0x64df830),(541,0x646aa60),(547,0x64df830)])
compare('iterator placed tail',start+523,tail[523:])
assert location != node.read(0x646ebd8,24)
slot(0x64df830,0x1680c10)

archive = v['archive']
members = subprocess.check_output(['ar','t',archive],text=True).splitlines()
def member(crate):
    item, = [m for m in members if '.'+crate+'-' in m]
    data = subprocess.check_output(['ar','p',archive,item])
    print(item,v['sha'](data))
    return v['ELFFile'](io.BytesIO(data))

core = member('core')
std = member('std')
name = unwrap
total = 0
for obj,addr,n,pos,got,dest in [
        (core,0x1680c10,25,21,0x64df730,0x1680e60),
        (core,0x1680e60,18,14,0x64df6b8,0x1680e80),
        (core,0x1680e80,44,40,0x64e1f30,0x5c826c0),
        (std,0x5c826c0,29,25,0x64ec5d8,0x5c78380)]:
    sec = section(obj,name)
    code = sec.data()
    print(sec.name)
    assert len(code)==n and sec.name.startswith('.text.') and sec.name.endswith(name)
    rs = v['relocs'](obj,sec.name)
    print(name,hex(addr),code.hex(),rs)
    fields = [(pos,got)]
    if name==unwrap:
        p,k,b,s = rs.pop(0)
        assert (p,k,b)==(10,2,-4)
        message = obj.get_section_by_name(s).data()
        assert len(message)==43 and not v['relocs'](obj,s)
        compare(message.decode(),0x46e992,message)
        fields.append((10,0x46e992))
    (p,k,b,callee), = rs
    assert (p,k,b)==(pos,9,-4) and code[pos-2:pos]==bytes.fromhex('ff15')
    slot(got,dest)
    compare('placed',addr,placed(code,addr,fields))
    count = sum(x==y for x,y in zip(code,node.read(addr,n),strict=True))
    print('raw',count,'of',n)
    total += count
    v['ranges'][name]=(addr,n)
    name = callee
print(node.fdes())
print('PASS 2 locations, 1 shared path, 1 message, 4 library FDEs, raw',total,'of 116, placed 116/116')
