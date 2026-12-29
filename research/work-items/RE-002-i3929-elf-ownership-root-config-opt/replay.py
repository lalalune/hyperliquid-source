#!/usr/bin/env python3
"""MIT. Offline Rust data/relocation comparison, no captured-code execution."""
import hashlib,io,json,struct,subprocess,sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(raw).hexdigest()==SHA
secs=sections(raw);fdes={f['start']:f for f in fde_extents(raw)[1]}
def offset(a,n=1):
 s=next(s for s in secs if s['name']!='.bss' and s['address']<=a and a+n<=s['address']+s['size'])
 return s['offset']+a-s['address']
def read(a,n):return raw[offset(a,n):offset(a,n)+n]
def q(a):return struct.unpack('<Q',read(a,8))[0]
s=next(s for s in secs if s['name']=='.rela.dyn');rels={}
for o in range(s['offset'],s['offset']+s['size'],24):
 a,t,v=struct.unpack_from('<QQq',raw,o)
 if t==8:rels[a]=(v,o)
def rr(a):
 v,o=rels[a];return [hex(a),hex(v),hex(o),raw[o:o+24].hex()]
layout=json.loads((HERE/'layout.json').read_text(encoding="utf-8"))
objects={};places={};externs={};node_set=set();bindings=[]
for g in layout['arrays']:
 a=g['va'];objects[f'n_{a:x}']=(a,40*len(g['rows']))
 for i,r in enumerate(g['rows']):
  p=r['va'];assert p==a+40*i and p not in node_set;node_set.add(p)
  assert q(p)==1 and q(p+16)==r['count']
  assert [rels.get(p+j,(0,))[0] for j in (8,24,32)]==[r[k] for k in ('name','children','handler')]
  assert read(r['name'],len(r['text'])+1)==r['text'].encode()+b'\0'
  if r['handler']:
   assert r['handler'] in fdes and r['count']==r['children']==0 and r['kind']=='leaf'
   externs[f'h_{r["handler"]:x}']=r['handler']
  else:
   assert r['count'] and r['kind']==('named' if q(r['children'])==1 else 'indexed')
  bindings.append([hex(p),r['text'],r['count'],hex(r['children']),hex(r['handler'])])
for s in layout['strings']:
 a=s['va'];n=len(s['text'])+1
 assert read(a,n)==s['text'].encode()+b'\0'
 if s['external']:externs[f's_{a:x}']=a
 else:objects[f's_{a:x}']=(a,n)
for x in layout['external_children']:
 a=x['va'];externs[f'x_{a:x}']=a
 if x['kind']=='indexed':assert x['count']==1 and q(a)==0 and rels[a+8][0] in fdes
 else:
  assert x['kind']=='named'
  for i in range(x['count']):assert q(a+40*i)==1 and a+40*i+8 in rels
places={n:a for n,(a,_) in objects.items()}|externs
assert node_set=={0x64da4c0}|set(range(0x64da500,0x64da708,40))|set(range(0x64ded20,0x64def00,40))|set(range(0x64de2e0,0x64ded08,40))
# Explicit root linkage and distinct complete option/config arrays.
assert rels[0x64da4d8][0]==0x64da500 and q(0x64da4d0)==13
assert rels[0x64da5e0][0]==0x64ded20 and q(0x64da5d8)==12
assert rels[0x64da608][0]==0x64de2e0 and q(0x64da600)==65
# Only instruction windows relevant to consuming these data objects; enclosing
# FDEs are decoded in full to avoid treating an arbitrary byte as an instruction.
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
code=[]
for a,lo,hi,role in [(0x63a88a0,0x63a890c,0x63a8950,'name entry root and leaf dispatch'),(0x636e340,0x636e390,0x636e3e0,'child tag and count'),(0x636e340,0x636e430,0x636e470,'named array stride'),(0x63a8ff0,0x63a8ff0,0x63a90d0,'MIB root and first-level selection')]:
 f=fdes[a];b=read(a,f['end']-a);ins=list(md.disasm(b,a));assert sum(i.size for i in ins)==len(b)
 selected=[i for i in ins if lo<=i.address<hi]
 code.append(dict(role=role,fde_start=hex(a),fde_end=hex(f['end']),fde_offset=hex(f['fde']),fde_sha256=hashlib.sha256(b).hexdigest(),instructions=[[hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip()] for i in selected]))
assert read(0x63a890c,7).hex()=='488d35ad1b1300'
assert 0x63a8913+struct.unpack('<i',read(0x63a890f,4))[0]==0x64da4c0
assert read(0x636e39f,4).hex()=='4d8b4e18'
assert read(0x636e3b8,4).hex()=='498b7610'
assert read(0x636e452,4).hex()=='4983c428'
for site,target in [(0x63a9063,0x64da500),(0x63a906d,0x64da4c0),(0x63a9098,0x64da4d0)]:
 ins=next(md.disasm(read(site,15),site))
 assert any(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and ins.address+ins.size+op.mem.disp==target for op in ins.operands)

# Full source comparison. The external map is a placement assumption and stays
# explicit; no source bytes or relocation fields are filled from target bytes.
work=ROOT/'work/worker46-root-config-opt';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
flags=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=2','-C','relocation-model=pic']
def build(source,out):subprocess.run(['rustc',*flags,str(source),'-o',str(out)],check=True,cwd=ROOT)
for i in (1,2):build(HERE/'tree.rs',work/f'tree{i}.o')
obj=(work/'tree1.o').read_bytes();assert obj==(work/'tree2.o').read_bytes()
def extract(data):
 elf=ELFFile(io.BytesIO(data));st=elf.get_section_by_name('.symtab');syms={s.name:s for s in st.iter_symbols() if s.name}
 assert {n for n,s in syms.items() if s['st_shndx']=='SHN_UNDEF'}==set(externs)
 result=[]
 for name,(a,n) in sorted(objects.items()):
  sym=syms[name];assert sym['st_size']==n
  start=sym['st_value'];sec=elf.get_section(sym['st_shndx']);b=sec.data()[start:start+n];rs=[]
  for reloc in elf.iter_sections():
   if reloc['sh_type']=='SHT_RELA' and reloc['sh_info']==sym['st_shndx']:
    for r in reloc.iter_relocations():
     if start<=r['r_offset']<start+n:
      assert r['r_info_type']==1
      target=st.get_symbol(r['r_info_sym']).name;add=r['r_addend'];assert target in places
      rs.append((r['r_offset']-start,places[target]+add,target,add))
  result.append((name,a,b,rs))
 return result
records=extract(obj)
def compare(rows):
 assert {n for n,_,_,_ in rows}==set(objects) and len(rows)==len(objects)
 for name,a,b,rs in rows:
  assert (a,len(b))==objects[name]
  expected={slot-a:v for slot,(v,_) in rels.items() if a<=slot<a+len(b)}
  actual={o:v for o,v,_,_ in rs};assert len(actual)==len(rs) and expected==actual,('relocations',name)
  assert b==read(a,len(b)),('raw storage',name)
  for base in (0,0x700000000000):
   source=bytearray(b);target=bytearray(read(a,len(b)))
   for o,v in actual.items():struct.pack_into('<Q',source,o,base+v)
   for o,v in expected.items():struct.pack_into('<Q',target,o,base+v)
   assert source==target,('relocated data',name)
compare(records)
covered=set()
for _,a,b,_ in records:covered.update(range(a,a+len(b)))
controls=[]
def reject(label,rows):
 try:compare(rows)
 except AssertionError:controls.append(label)
 else:raise AssertionError(('accepted mutation',label))
def change(label,name,off=None,links=None,truncate=False):
 rows=list(records);i=next(i for i,r in enumerate(rows) if r[0]==name);n,a,b,rs=rows[i]
 if off is not None:b=b[:off]+bytes([b[off]^1])+b[off+1:]
 if truncate:b=b[:-1]
 if links is not None:rs=links(list(rs))
 rows[i]=(n,a,b,rs);reject(label,rows)
change('root tag','n_64da4c0',off=0)
change('root padding','n_64da4c0',off=1)
change('root count','n_64da4c0',off=16)
change('last option field truncated','n_64de2e0',truncate=True)
change('missing root child relocation','n_64da4c0',links=lambda rs:rs[:-1])
change('root child shifted one byte','n_64da4c0',links=lambda rs:[(o,v+1,s,ad+1) if o==24 else (o,v,s,ad) for o,v,s,ad in rs])
change('swap config opt child relocations','n_64da500',links=lambda rs:[(o,{0x64ded20:0x64de2e0,0x64de2e0:0x64ded20}.get(v,v),s,ad) for o,v,s,ad in rs])
name=next(n for n in objects if n.startswith('s_'))
change('NUL name content',name,off=0)
change('handler FDE plus one','n_64ded20',links=lambda rs:[(o,v+1,s,ad+1) if s.startswith('h_') else (o,v,s,ad) for o,v,s,ad in rs])
for old,new,label in [('count: children.len(),','count: children.len() + 1,','compiled named constructor count'),('count: 1, children: child.cast(),','count: 0, children: child.cast(),','compiled indexed constructor count')]:
 text=(HERE/'tree.rs').read_text(encoding="utf-8");bad=text.replace(old,new);assert text!=bad
 (work/'bad.rs').write_text(bad, encoding="utf-8");build(work/'bad.rs',work/'bad.o');reject(label,extract((work/'bad.o').read_bytes()))
from collections import Counter
kinds=dict(sorted(Counter(s.split('_')[0] for _,_,_,rs in records for _,_,s,_ in rs).items()))
original=[dict(symbol=n,va=hex(a),file_offset=hex(offset(a)),size=len(b),bytes=read(a,len(b)).hex(),source_relocations=[[o,hex(v),s,ad] for o,v,s,ad in rs],target_relocations=[rr(a+o) for o,_,_,_ in rs]) for n,a,b,rs in records]
external=[]
for name,a in sorted(externs.items()):
 r=dict(symbol=name,va=hex(a))
 if name.startswith('h_'):r.update(fde_end=hex(fdes[a]['end']),fde_offset=hex(fdes[a]['fde']))
 elif name.startswith('x_'):r.update(tag=q(a),first_record=read(a,16 if q(a)==0 else 40).hex())
 else:r.update(value=read(a,1).hex())
 external.append(r)
result=dict(target_sha256=SHA,compiler=version,capstone=capstone.__version__,flags=flags,object_sha256=hashlib.sha256(obj).hexdigest(),nodes=len(node_set),unique_compared_bytes=len(covered),record_bytes=3640,string_bytes=sum(len(b) for n,_,b,_ in records if n.startswith('s_')),relocations=sum(len(rs) for _,_,_,rs in records),relocation_kinds=kinds,controls=controls,bindings=bindings,code=code,externals=external,objects=original)
if '--record' in sys.argv:(HERE/'observations.json').write_text(json.dumps(result,indent=1)+'\n', encoding="utf-8")
else:assert result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'frozen evidence differs'
print(json.dumps({k:v for k,v in result.items() if k not in ('bindings','code','externals','objects')},indent=2))
print('PASS: 91 distinct nodes, two fresh identical Rust objects, relocation plans at two bases; target never executed')
