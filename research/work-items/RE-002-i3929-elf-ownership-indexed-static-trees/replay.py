#!/usr/bin/env python3
"""MIT. Compile typed Rust data and compare symbolic links; never execute target."""
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest()==SHA
secs=sections(raw); fdes={f['start']:f for f in fde_extents(raw)[1]}
def offset(a,n=1):
    s=next(s for s in secs if s['name']!='.bss' and s['address']<=a and a+n<=s['address']+s['size'])
    return s['offset']+a-s['address']
def read(a,n):
    o=offset(a,n); return raw[o:o+n]
def u64(a):return struct.unpack('<Q',read(a,8))[0]
relsec=next(s for s in secs if s['name']=='.rela.dyn'); rel={}
for o in range(relsec['offset'],relsec['offset']+relsec['size'],24):
    a,t,v=struct.unpack_from('<QQq',raw,o)
    if t==8:rel[a]=(v,o)
def rrecord(a):
    v,o=rel[a];return dict(slot=hex(a),target=hex(v),file_offset=hex(o),bytes=raw[o:o+24].hex())
def cstring(a):return read(a,256).split(b'\0')[0].decode('ascii')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
layout=json.loads((HERE/'layout.json').read_text(encoding="utf-8"))
objects={}; strings={}; externs={}; nodes={}
for g in layout['arrays']:
    a=g['va'];objects[f'n_{a:x}']=(a,40*len(g['rows']))
    for i,r in enumerate(g['rows']):
        assert r['va']==a+40*i and r['va'] not in nodes
        p=r['va'];nodes[p]=r
        assert u64(p)==1 and u64(p+16)==r['count']
        for field,off in [('name',8),('children',24),('handler',32)]:
            assert rel.get(p+off,(0,))[0]==r[field]
        if r['handler']:
            assert r['count']==0 and not r['children'] and r['handler'] in fdes
            externs[f'h_{r["handler"]:x}']=r['handler']
        else:
            assert r['count']>0
for s in layout['strings']:
    a=s['va'];b=s['text'].encode()+b'\0';assert read(a,len(b))==b
    strings[f's_{a:x}']=(a,len(b))
for f in layout['families']:
    d=f['descriptor'];objects[f'd_{d:x}']=(d,16);externs[f'cb_{f["callback"]:x}']=f['callback']
    assert u64(d)==0 and rel[d+8][0]==f['callback']
# Confirm the complete recursive closure, including the nested mutex child array.
visited=set()
def visit(a):
    if a in visited:return
    visited.add(a);r=nodes[a]
    if r['count']:
        for i in range(r['count']):visit(r['children']+40*i)
for f in layout['families']:visit(f['root'])
assert visited==set(nodes)
addresses={n:a for n,(a,_) in (objects|strings).items()}|externs
# Re-establish each named root path through actual RELATIVE edges. The one
# intervening stats.arenas index bridge is resolved from its callback's LEA.
paths=[]
for f in layout['families']:
    node=0x64da4c0;chain=[]
    for label in f['path'].split('.'):
        child=rel[node+24][0];count=u64(node+16)
        chain.append(rrecord(node+24))
        if label=='<index>':
            assert u64(child)==0 and count==1
            callback=rel[child+8][0];cf=fdes[callback]
            ins=list(md.disasm(read(callback,cf['end']-callback),callback))
            roots=[i.address+i.size+op.mem.disp for i in ins if i.mnemonic=='lea' for op in i.operands if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and i.address+i.size+op.mem.disp in range(0x64da000,0x64e0000)]
            assert len(roots)==1;node=roots[0];chain.append(rrecord(child+8))
        else:
            matches=[child+40*i for i in range(count) if cstring(rel[child+40*i+8][0])==label]
            assert len(matches)==1;node=matches[0]
    assert rel[node+24][0]==f['descriptor'] and u64(node+16)==1
    chain.append(rrecord(node+24));paths.append(dict(path=f['path'],parent=hex(node),chain=chain))
# Original full callback instruction bytes and caller slices, without masks.
code=[]
def record_code(a,b,role):
    owner=next(v for v in fdes.values() if v['start']<=a and b<=v['end'])
    data=read(a,b-a);ins=list(md.disasm(data,a));assert sum(i.size for i in ins)==len(data)
    out=dict(role=role,start=hex(a),end=hex(b),file_offset=hex(offset(a)),fde_start=hex(owner['start']),fde_end=hex(owner['end']),fde_file_offset=hex(owner['fde']),sha256=hashlib.sha256(data).hexdigest(),instructions=[dict(va=hex(i.address),bytes=i.bytes.hex(),asm=(i.mnemonic+' '+i.op_str).rstrip()) for i in ins])
    code.append(out);return ins
for f in layout['families']:
    a=f['callback'];b=fdes[a]['end'];ins=record_code(a,b,f['path'])
    assert [i.mnemonic for i in ins]==['endbr64','cmp','mov','lea','cmova','ret']
    assert ins[1].op_str==f'rcx, {hex(f["bound"])}'
    lea=ins[3];assert lea.address+lea.size+lea.operands[1].mem.disp==f['root']
    assert ins[2].op_str=='edx, 0' and ins[4].op_str=='rax, rdx'
    assert read(b,(-b)%16)==b'\xcc'*((-b)%16)
record_code(0x636e668,0x636e68f,'name resolver callback ABI')
record_code(0x63a8b59,0x63a8b7d,'MIB walk callback ABI')
# Externals are dependency boundaries, not locally reconstructed functions.
external_records=[dict(symbol=n,va=hex(a),fde_end=hex(fdes[a]['end']),fde_file_offset=hex(fdes[a]['fde'])) for n,a in sorted(externs.items())]
work=ROOT/'work/worker46-indexed-static-trees';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
flags=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=2','-C','relocation-model=pic']
for k in (1,2):
    subprocess.run(['rustc',*flags,str(HERE/'trees.rs'),'-o',str(work/f'trees{k}.o')],check=True,cwd=ROOT)
obj=(work/'trees1.o').read_bytes();assert obj==(work/'trees2.o').read_bytes()
elf=ELFFile(io.BytesIO(obj));symtab=elf.get_section_by_name('.symtab')
symbols={s.name:s for s in symtab.iter_symbols() if s.name}
assert {n for n,s in symbols.items() if s['st_shndx']=='SHN_UNDEF'}==set(externs)
source_records=[]
for name,(a,n) in sorted((objects|strings).items()):
    sym=symbols[name];assert sym['st_size']==n
    sec=elf.get_section(sym['st_shndx']);start=sym['st_value']
    data=sec.data()[start:start+n];assert len(data)==n
    source_rels=[]
    for rs in elf.iter_sections():
        if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
            for r in rs.iter_relocations():
                if start<=r['r_offset']<start+n:
                    assert r['r_info_type']==1
                    target=symtab.get_symbol(r['r_info_sym']).name
                    assert target in addresses
                    source_rels.append((r['r_offset']-start,addresses[target]+r['r_addend'],target,r['r_addend']))
    source_records.append((name,a,data,source_rels))
def compare(records):
    count=0;bytes_checked=0
    for name,a,data,rs in records:
        n=len(data);assert n==(objects|strings)[name][1],('extent',name)
        target=bytearray(read(a,n));placed=bytearray(data)
        expected={slot-a:v for slot,(v,_) in rel.items() if a<=slot<a+n}
        actual={off:v for off,v,_,_ in rs};assert len(actual)==len(rs)
        assert actual==expected,('relocations',name)
        # Explicitly apply both link plans; no bytes or displacement masks.
        for off,v in actual.items():
            assert 0<=off and off+8<=n
            struct.pack_into('<Q',placed,off,v);struct.pack_into('<Q',target,off,expected[off])
        assert placed==target,('data',name)
        # Preserve/compare zero-initialized pointer storage separately.
        assert data==read(a,n),('unrelocated storage',name)
        count+=len(rs);bytes_checked+=n
    assert len(records)==len(objects)+len(strings)
    return count,bytes_checked
relcount,bytecount=compare(source_records)
from collections import Counter
kinds=dict(sorted(Counter(sym.split('_')[0] for _,_,_,rs in source_records for _,_,sym,_ in rs).items()))
assert kinds=={'cb':6,'h':38,'n':7,'s':45}
unique_bytes=set()
for _,a,data,_ in source_records:
    cells=set(range(a,a+len(data)));assert not cells & unique_bytes
    unique_bytes.update(cells)
assert len(unique_bytes)==bytecount==2277
# Controls change one independent compiler result / link-plan property at a time.
controls=[]
def reject(label,idx,data=None,rs=None):
    test=list(source_records);name,a,b,r=test[idx];test[idx]=(name,a,b if data is None else data,r if rs is None else rs)
    try:compare(test)
    except AssertionError:controls.append(label)
    else:raise AssertionError(('control accepted',label))
ni=next(i for i,x in enumerate(source_records) if x[0].startswith('n_') and len(x[3])==2)
name,a,b,rs=source_records[ni]
for label,off in [('named tag',0),('child count',16),('tag padding',1)]:
    bad=bytearray(b);bad[off]^=1;reject(label,ni,bytes(bad))
bad=list(rs);o,v,s,ad=bad[-1];bad[-1]=(o,v+1,s,ad+1);reject('mid-record child link',ni,rs=bad)
reject('missing relocation',ni,rs=rs[:-1]);reject('truncated last field',ni,data=b[:-1])
si=next(i for i,x in enumerate(source_records) if x[0].startswith('s_') and len(x[2])>1)
bad=bytearray(source_records[si][2]);bad[0]^=1;reject('name content',si,bytes(bad))
di=next(i for i,x in enumerate(source_records) if x[0].startswith('d_'))
rs=list(source_records[di][3]);o,v,s,ad=rs[0];rs[0]=(o,v+1,s,ad+1);reject('callback FDE plus one',di,rs=rs)
# Real independent recompilation control, preserving the actual relocation table.
mut=(HERE/'trees.rs').read_text(encoding="utf-8").replace('count: children.len(),','count: children.len() + 1,')
assert mut!=(HERE/'trees.rs').read_text(encoding="utf-8")
(work/'bad.rs').write_text(mut, encoding="utf-8")
subprocess.run(['rustc',*flags,str(work/'bad.rs'),'-o',str(work/'bad.o')],check=True,cwd=ROOT)
badelf=ELFFile(io.BytesIO((work/'bad.o').read_bytes()));badsyms=badelf.get_section_by_name('.symtab')
bs=next(s for s in badsyms.iter_symbols() if s.name==source_records[ni][0]);bd=badelf.get_section(bs['st_shndx']).data()[bs['st_value']:bs['st_value']+bs['st_size']]
reject('Rust branch constructor off by one',ni,data=bd)
original=[]
for name,a,data,rs in source_records:
    original.append(dict(symbol=name,va=hex(a),file_offset=hex(offset(a)),size=len(data),target_bytes=read(a,len(data)).hex(),source_sha256=hashlib.sha256(data).hexdigest(),source_relocations=[dict(offset=o,symbol=s,addend=ad,target=hex(v)) for o,v,s,ad in rs],target_relocations=[rrecord(a+o) for o,_,_,_ in rs]))
result=dict(target_sha256=SHA,compiler=version,flags=flags,object_sha256=hashlib.sha256(obj).hexdigest(),data_bytes=sum(n for _,n in objects.values()),string_bytes=sum(n for _,n in strings.values()),relocations=relcount,relocation_kinds=kinds,unique_target_bytes=bytecount,nodes=len(nodes),descriptors=len(layout['families']),arrays=len(layout['arrays']),external_functions=len(externs),controls=controls,paths=paths,code=code,externals=external_records,objects=original)
# Compiler object container metadata is recorded but not part of target identity.
if '--record' in sys.argv:(HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
else:assert result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'frozen observations differ'
print(json.dumps({k:result[k] for k in ('target_sha256','compiler','object_sha256','data_bytes','string_bytes','relocations','relocation_kinds','unique_target_bytes','nodes','descriptors','arrays','external_functions','controls')},indent=2))
print('PASS: two fresh Rust object builds identical; complete selected data and symbolic relocation comparison; captured target never executed')
