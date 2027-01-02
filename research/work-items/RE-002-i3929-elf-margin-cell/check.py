"""RE-002 RR04. Follow the #115 tier array through both Once callsites."""
from hashlib import sha256
from pathlib import Path
import lzma
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
t = u.load_target()
print('node #115', u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
root = Path(sys.argv[1])
base, state, table = 0x64fb8f0, 0x64fd8f0, 0x646ea10
entry, init, once = 0x3c43150, 0x38dfb50, 0x5c87d50
register = 0x3c41b70
methods = {24:0x38df550,32:0x38db280}
imports = {0x64df508:'memcpy',0x64dffc8:'__errno_location',0x64e06b8:'syscall'}
helper = {0x64df9f0:(once,'4Once4call'),0x64dffd0:(0x5c9d1a0,'14panic_poisoned'),
          0x64df830:(0x1680c10,'13unwrap_failed'),0x64df730:(0x1680e60,'5panic'),
          0x64df6b8:(0x1680e80,'9panic_fmt')}
stats = {}


def digest(b):
    return sha256(b).hexdigest()


def read(section,a,n):
    p = t._offset(section,a)
    assert t._offset(section,a+n-1)==p+n-1
    return t.data[p:p+n]


def body(f):
    return t.body(f,t.fdes[f]['end']-f)


def disp(p):
    return p+4+struct.unpack('<i',t.body(p,4))[0]


def load(pattern):
    path, = sorted(root.glob(pattern))
    return u.Object(path.read_bytes())


def section(obj,s,k,kind,add):
    r,i,b = obj.relocations(s)[k]
    assert (r,b)==(kind,add)
    _,_,dest,y,_ = obj.syms[i]
    assert dest and not y
    return dest


def compare(obj,s,f):
    src = obj.section(s)
    raw = body(f)
    assert len(src)==len(raw)
    fields = sorted(obj.relocations(s).items())
    mask = [(k,4) for k,_ in fields]
    assert all(0<k<=len(raw)-4 and x[0] in (2,4,9) for k,x in fields)
    assert len({j for k,_ in fields for j in range(k,k+4)})==4*len(fields)
    assert src!=raw and u.same_code(src,mask,raw)
    assert not u.same_code(src,mask,bytes([raw[0]^1])+raw[1:])
    assert not u.differences(obj.frame(s,0),t.frame(f))
    assert any(sec==s and x==0 and n==len(raw) for names,sec,x,n in obj.functions())
    stats[f] = len(raw),sum(a==b for a,b in zip(raw,src)),len(raw)-4*len(mask)
    print('body',hex(f),hex(t.fdes[f]['end']),hex(t.frame(f)['fde']),s,*stats[f],digest(src),digest(raw))
    for k,(kind,i,add) in fields:
        a = disp(f+k)
        sym = obj.symbol(i)
        print('field',k,kind,add,raw[k:k+4].hex(),hex(a),sym)
        if kind==9:
            if a in imports:
                assert imports[a]==sym
            else:
                dest,token = helper[a]
                assert sym.endswith(token) and rel[a]==dest and dest in t.fdes
        elif kind==4:
            if sym=='_Unwind_Resume':
                assert a==0x63f0a50
            else:
                assert a==0x4556c50 and '6lookup' in sym
                negative(obj,section(obj,s,k,4,-4),a)
        elif a in (base,state):
            assert f==entry and section(obj,s,k,2,a-base-4)==cell
        elif a==table:
            assert f==entry and section(obj,s,k,2,-4)==vtable
        elif a==0x947eac:
            assert f==once
            sec = section(obj,s,k,2,-4)
            code = {ip for ip,_,_,_ in md.disasm_lite(raw,f)}
            slots = obj.relocations(sec)
            assert obj.section(sec)==bytes(16) and sorted(slots)==[0,4,8,12]
            for j,(ty,index,offset) in slots.items():
                assert ty==2 and obj.syms[index][2:4]==(s,0)
                edge = a+struct.unpack('<i',read('.rodata',a+j,4))[0]
                assert edge in code and edge==f+offset-j
                print('jump',hex(a+j),hex(edge))
        else:
            sec = section(obj,s,k,2,-4)
            data = obj.section(sec)
            if a in (0x646ea38,0x646ea78,0x64c3a58,0x64768c0):
                record = read('.data.rel.ro',a,24)
                n,line,col = struct.unpack_from('<QII',record,8)
                path = read('.rodata',rel[a],n)
                (j,(ty,idx,off)), = obj.relocations(sec).items()
                assert (j,ty)==(0,1)
                _,_,st,y,_ = obj.syms[idx]
                name = obj.section(st)[y+off:y+off+struct.unpack_from('<Q',data,8)[0]]
                if a==0x64768c0:
                    assert record!=data and name.endswith(b'margin_resolver.rs')
                    assert (path,line,col)==(b'l1/src/perp_meta.rs',247,72)
                else:
                    assert record==data and name==path
                print('location',hex(a),hex(rel[a]),path.decode(),record.hex(),data.hex())
            else:
                assert a in (0x949565,0x949c9e,0x46e992)
                assert data==read('.rodata',a,len(data))
                print('literal',hex(a),data.hex())


def negative(obj,s,f):
    src,raw = obj.section(s),body(f)
    assert len(src)!=len(raw)
    print('unequal extent',hex(f),s,len(src),len(raw),digest(src),digest(raw))


rel = {}
with open(u.TARGET,'rb') as stream:
    elf = ELFFile(stream)
    dyn = elf.get_section_by_name('.dynsym')
    names = {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        a,k = r['r_offset'],r['r_info_type']
        if k==8:
            rel[a] = r['r_addend']
        elif a in imports:
            assert k==6 and r['r_addend']==0
            names[a] = dyn.get_symbol(r['r_info_sym']).name
    assert names==imports
    for a,name in sorted(names.items()):
        print('import',hex(a),name)

o = load('probe.probe.*.rcgu.o')
std = load('probe.std-*.rcgu.o.rcgu.o')
core = load('probe.core-*.rcgu.o.rcgu.o')
resolver, = [s for names,s,x,n in o.functions() if '7resolve17h' in names[0]]
cell = section(o,resolver,46,2,-4)
vtable = section(o,resolver,366,2,-4)
assert '8BUILTINS17h' in o.section_name(cell)
assert sorted(o.relocations(cell))==[0]
assert [(x,n) for pos,ty,s,x,n in o.syms if s==cell and ty==1]==[(0,8200)]
assert sorted(o.relocations(resolver))==[27,46,221,337,359,366,373,395,410,416]
assert sorted(o.relocations(vtable))==[24,32]
for s,a,size,sec in [(cell,base,8200,'.data'),(vtable,table,40,'.data.rel.ro')]:
    data = o.section(s)
    assert len(data)==size and read(sec,a,size)==data
    assert [at-a for at in sorted(rel) if a<=at<a+size]==sorted(o.relocations(s))
    assert read(sec,a+8,size)!=data
    print('data',hex(a),size,digest(data),data[:40].hex(),data[-8:].hex())
    for j in o.relocations(s):
        print('pointer',hex(a+j),hex(rel[a+j]),section(o,s,j,1,0))
assert o.section(cell)==bytes(8192)+struct.pack('<Q',3)
assert o.section(vtable)==struct.pack('<5Q',0,8,8,0,0)
assert rel[base]==init and rel[0x64e6dc0]==entry and rel[0x64e94f0]==0x38b4cb0
assert {j:rel[table+j] for j in methods}==methods
with lzma.open('research/work-items/RE-002-node115-data-objects/objects.tsv.xz','rt') as rows:
    parts = [(int(a,16)-base,int(n),kind,int(equal)) for a,n,kind,equal,_ in
             (r.split('\t') for r in rows) if base<=int(a,16)<state+8]
assert [(k,n,m) for k,n,_,m in parts]==[(0,8,0),(8,1592,0),(1600,6592,0),(8192,8,0)]
print('audit',parts)
compare(o,resolver,entry)
thunk = section(o,cell,0,1,0)
assert len(o.section(thunk))==14 and len(body(init))==1450
assert 'try_from_fn_erased' in o.symbol(o.relocations(thunk)[5][1])
negative(o,thunk,init)
for k,f in methods.items():
    s = section(o,vtable,k,1,0)
    compare(o,s,f)
    assert t.body(f+66,7)==bytes.fromhex('ff13ba00200000')
    assert disp(f+81)==0x64df508
    assert disp(f+99)==0x646ea78
    assert [disp(f+j) for j in (105,111)]==[0x64df830,0x64dffd0]
for obj,a in [(std,0x64df9f0),(std,0x64dffd0),(core,0x64df830)]:
    f,token = helper[a]
    s, = [s for names,s,x,n in obj.functions() if names[0].endswith(token) and n==len(body(f))]
    compare(obj,s,f)
print("summary",len(stats),*map(sum,zip(*stats.values())))


def block(f,a,end):
    code = {ip:(n,op,v) for ip,n,op,v in md.disasm_lite(body(f),f)}
    assert a in code and (end in code or end==t.fdes[f]['end'])
    print("block",hex(f),hex(t.fdes[f]['end']),hex(a),hex(end),t.body(a,end-a).hex())
    for ip,(n,op,v) in code.items():
        if a<=ip<end:
            if 'rip' in v:
                target = disp(ip+n-4)
                v = re.sub(r'\[rip [+-] 0x[0-9a-f]+\]',f'[{target:#x}]',v)
            print(hex(ip),op,v)


# Record full straight-line argument setup and both return continuations.
block(register,0x3c41b96,0x3c41bd7)
block(register,0x3c41f12,0x3c41f5e)
block(entry,0x3c4315d,0x3c43191)
block(entry,0x3c4329e,0x3c432e7)
assert disp(0x3c41b98)==state and disp(0x3c41bb9)==base+32*50
assert disp(0x3c41bd3)==0x64e94f0 and disp(0x3c41ba0)==0x3c41f12
assert [disp(x) for x in (0x3c41f18,0x3c41f34,0x3c41f3b,0x3c41f42,0x3c41f52)]==[
    base,state,table,0x646ea38,0x64df9f0]
assert disp(0x3c41f5a)==0x3c41ba4 and disp(0x3c432e3)==0x3c43177
assert t.body(0x3c4315d,3)==bytes.fromhex('83fa32') and t.body(0x3c43160,2)==bytes.fromhex('732f')
assert t.body(0x3c43177,4)==bytes.fromhex('49c1e605')
block(once,0x5c87d61,0x5c87d7a)
block(once,0x5c87d90,0x5c87daf)
block(once,0x5c87e28,0x5c87e4e)
assert t.body(0x5c87d61,8)==bytes.fromhex('48894db0488955b8')
assert t.body(0x5c87e3c,11)==bytes.fromhex('488b7db8488b45b0ff5020')
offset = t.body(0x5c87e46,1)[0]
assert rel[table+offset]==0x38db280 and offset==32
swapped = {table+24:methods[32],table+32:methods[24]}
assert swapped[table+offset]!=rel[table+offset]
assert o.section(section(o,vtable,24,1,0))==o.section(section(o,vtable,32,1,0))
block(methods[offset],0x38db2a2,0x38db2d5)
block(init,init,0x38dfb97)
block(init,0x38dfc27,0x38dfc54)
block(init,0x38dfd0f,0x38dfd33)
block(init,0x38e0073,0x38e008e)
assert disp(0x38dfb8c)==0x458830 and disp(0x38dfb93)==0x458820
assert read('.rodata',0x458820,32)==struct.pack('<4Q',0,8,0,0)
assert [disp(k) for k in (0x38dfca6,0x38dfd10,0x38dfd1b)]==[0x370dff0,0x3db1bd0,0x3cc5bd0]
assert disp(0x38e008a)==0x64df508 and t.body(0x38e007b,5)==bytes.fromhex('ba00200000')
# Test actual displacement and state corruption without modifying the ELF.
bad = bytearray(body(entry))
struct.pack_into('<i',bad,27,state+4-(entry+31))
assert u.same_code(o.section(resolver),[(k,4) for k in o.relocations(resolver)],bad)
assert entry+31+struct.unpack_from('<i',bad,27)[0]!=base+8192
for j in (0,1599,1600,8191,8192,8199):
    damaged = bytearray(read('.data',base,8200))
    damaged[j] ^= 1
    assert damaged!=o.section(cell)
assert base+32*49!=disp(0x3c41bb9)!=base+32*51 and base+32*256==state
print('PASS state+4 masked, wrong vtable slot, row 49/51, six cell bit flips and first code byte')
