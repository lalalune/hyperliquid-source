#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import bisect, hashlib, io, json, pathlib, re, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LABEL=b'struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration'
def digest(b): return hashlib.sha256(b).hexdigest()
def readva(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(('unmapped',hex(a),n))
def fileoff(e,a):
 for s in e.iter_sections():
  if s['sh_addr']<=a<s['sh_addr']+s['sh_size']:return s['sh_offset']+a-s['sh_addr']
 raise AssertionError(a)
def rels(e,idx):
 out=[]
 for s in e.iter_sections():
  if s['sh_type']=='SHT_RELA' and s['sh_info']==idx:
   sym=e.get_section(s['sh_link'])
   for r in s.iter_relocations():
    z=sym.get_symbol(r['r_info_sym']);out.append((r['r_offset'],r['r_info_type'],r['r_addend'],z))
 return out
def section_index(e,name): return next(i for i,s in enumerate(e.iter_sections()) if s.name==name)
def rejected(fn):
 try: fn()
 except (AssertionError,ValueError,struct.error): return 1
 raise AssertionError('corruption accepted')
def equal(a,b): assert a==b
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert digest(raw)==DIGEST
e=ELFFile(io.BytesIO(raw));text=e.get_section_by_name('.text');tb=text.data();base=text['sh_addr']
methods=[]
prefix=bytes.fromhex('488b3e488b4608488b4018488d35')
for m in re.finditer(re.escape(prefix),tb):
 i=m.start();body=tb[i:i+25]
 if body[18:19]!=b'\xba' or body[23:]!=b'\xff\xe0':continue
 n=struct.unpack_from('<I',body,19)[0]
 if n!=len(LABEL):continue
 a=base+i;lit=a+18+struct.unpack_from('<i',body,14)[0]
 if readva(e,lit,n)==LABEL:methods.append((a,lit,body))
assert [a for a,_,_ in methods]==[0x292d3b0,0x46de030,0x53d6810]
fdes={x['initial_location']:x for x in e.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
cs=Cs(CS_ARCH_X86,CS_MODE_64)
method_records=[]
for a,lit,b in methods:
 f=fdes[a];assert f['address_range']==len(b)==25
 method_records.append(dict(va=hex(a),file_offset=hex(fileoff(e,a)),fde_offset=hex(f.offset),length=25,bytes=b.hex(),sha256=digest(b),literal_va=hex(lit),literal=LABEL.decode(),instructions=[f'{i.address:#x}: {i.mnemonic} {i.op_str}' for i in cs.disasm(b,a)]))
for seed in json.loads((P/'focused-seeds.json').read_text(encoding="utf-8")):
 w=seed['record'];a=w['start'];b=readva(e,a,w['end']-a)
 assert a in [x[0] for x in methods] and digest(b)==w['target_body_sha256']
rr=list(e.get_section_by_name('.rela.dyn').iter_relocations()); tables=[]
for r in rr:
 if r['r_addend'] not in [a for a,_,_ in methods]:continue
 a=r['r_offset']-24;s=e.get_section_by_name('.data.rel.ro');assert s['sh_addr']<=a<a+32<=s['sh_addr']+s['sh_size'];assert a%8==0
 local=[z for z in rr if a<=z['r_offset']<a+32]
 assert len(local)==1 and r['r_info_type']==8 and r['r_info_sym']==0
 b=readva(e,a,32);assert struct.unpack('<4Q',b)==(0,0,1,0)
 tables.append(dict(va=hex(a),file_offset=hex(fileoff(e,a)),bytes=b.hex(),method=hex(r['r_addend']),relocation=dict(offset=hex(r['r_offset']),type=8,symbol=0,addend=hex(r['r_addend']))))
assert [x['va'] for x in tables]==['0x6425ab0','0x643c9f8','0x6480c00','0x6490330','0x64a4e20']
# Check table references at actual instruction boundaries in enclosing FDEs.
starts=sorted(fdes);xref={x['va']:[] for x in tables}
for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',tb):
 i=m.start();a=base+i;dest=a+7+struct.unpack_from('<i',tb,i+3)[0]
 if hex(dest) not in xref:continue
 f=fdes[starts[bisect.bisect_right(starts,a)-1]]; start=f['initial_location'];size=f['address_range']
 if not start<=a<start+size:continue
 ins=next((z for z in cs.disasm(readva(e,start,size),start) if z.address==a),None)
 if ins and ins.size==7 and ins.mnemonic=='lea':xref[hex(dest)].append(dict(va=hex(a),fde=hex(start),instruction=ins.mnemonic+' '+ins.op_str))
for row in tables:row['xrefs']=xref[row['va']];assert row['xrefs']
observations=dict(target_sha256=DIGEST,methods=method_records,tables=tables)
if '--record' in sys.argv:(P/'observations.json').write_text(json.dumps(observations,indent=2)+'\n', encoding="utf-8")
else:assert json.loads((P/'observations.json').read_text(encoding="utf-8"))==observations
with tempfile.TemporaryDirectory(dir=P,prefix='.build-') as d:
 d=pathlib.Path(d)
 flags=['rustc','--edition=2021','--crate-type=lib','-C','opt-level=3','-C','codegen-units=1','--emit=obj',str(P/'visitor.rs')]
 for n in ['a','b']:subprocess.run(flags+['-o',str(d/(n+'.o'))],check=True)
 obj=(d/'a.o').read_bytes();assert obj==(d/'b.o').read_bytes();o=ELFFile(io.BytesIO(obj))
 syms=o.get_section_by_name('.symtab');export=next(z for z in syms.iter_symbols() if z.name=='DEPOSIT_PRUNE');er=rels(o,export['st_shndx']);assert len(er)==1
 vrel=next(z for z in er if z[0]==8);assert vrel[1:3]==(1,0)
 vi=vrel[3]['st_shndx'];v=o.get_section(vi);vb=v.data();assert len(vb)==32 and v['sh_addralign']==8
 vr=rels(o,vi);assert len(vr)==1 and vr[0][:3]==(24,1,0)
 ms=vr[0][3];mi=ms['st_shndx'];mb=o.get_section(mi).data();assert len(mb)==ms['st_size']==25
 mr=rels(o,mi);assert len(mr)==1 and mr[0][:3]==(14,2,-4)
 ls=mr[0][3];assert o.get_section(ls['st_shndx']).data()==LABEL
 count=0
 for a,lit,b in methods:
  placed=bytearray(mb);struct.pack_into('<i',placed,14,lit-(a+18));equal(bytes(placed),b)
  for i in range(25):
   bad=bytearray(placed);bad[i]^=1;count+=rejected(lambda:equal(bytes(bad),b))
  for length in [0,24,26]:count+=rejected(lambda:equal(bytes(placed)[:length] if length<25 else bytes(placed)+b'\0',b))
 for row in tables:
  target=bytes.fromhex(row['bytes']);equal(vb,target)
  resolved=bytearray(vb);struct.pack_into('<Q',resolved,24,int(row['method'],16))
  equal(struct.unpack('<4Q',resolved),(0,0,1,int(row['method'],16)))
  for i in range(32):
   bad=bytearray(vb);bad[i]^=1;count+=rejected(lambda:equal(bytes(bad),target))
  for n in [0,23,24,31,33]:count+=rejected(lambda:equal(vb[:n] if n<32 else vb+b'\0',target))
  expected=row['relocation']
  for key in expected:
   bad=dict(expected);bad[key]='invalid';count+=rejected(lambda:equal(bad,expected))
  count+=rejected(lambda:equal([], [expected]));count+=rejected(lambda:equal([expected,expected],[expected]))
  other=next(a for a,_,_ in methods if a!=int(row['method'],16));count+=rejected(lambda:equal(other,int(row['method'],16)))
 subprocess.run(['rustc','--edition=2021','--test',str(P/'visitor.rs'),'-o',str(d/'tests')],check=True)
 subprocess.run([str(d/'tests')],check=True)
 print(json.dumps(dict(target_sha256=DIGEST,complete_methods=3,complete_vtables=5,method_size=25,table_size=32,table_alignment=8,visitor_size=0,visitor_alignment=1,object_sha256=digest(obj),single_pc32_binding_per_method=True,raw_table_payload_equal=True,relocation_resolved_tables_equal=True,corruption_controls_rejected=count,tools=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),python=sys.version.split()[0])),indent=2))
