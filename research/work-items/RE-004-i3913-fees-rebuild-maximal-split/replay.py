#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
from pathlib import Path
import hashlib, io, itertools, json, struct, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
from transfer import analyze, pack, add, U
P=Path(__file__).resolve().parent;ROOT=P.parents[2];OUT=ROOT/'work/worker28/maximal-split';OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
sha=lambda x:hashlib.sha256(x).hexdigest()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
e=ELFFile(io.BytesIO(blob))
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
_,fs,_=fde_extents(blob);frames={f['start']:f for f in fs}
start,end=0x44ec410,0x44ec59f;assert frames[start]['end']==end
original=read(start,end-start)
flags=['--edition','2024','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','relocation-model=static']
def build(n):
 obj=OUT/f'build{n}.o';subprocess.run(['rustc','+1.95.0',*flags,str(P/'split.rs'),'-o',str(obj)],check=True)
 f=ELFFile(io.BytesIO(obj.read_bytes()));sym=f.get_section_by_name('.symtab').get_symbol_by_name('fee_maximal')[0];sec=f.get_section(sym['st_shndx']);raw=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rs=f.get_section_by_name('.rela'+sec.name);st=f.get_section(rs['sh_link'])
 rel=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
 return raw,rel
raw,rels=build(1);assert (raw,rels)==build(2)
bind={'split_join':0x3b917f0,'RELEASE':0x64df4a0,'SUB_FAILURE':0x64df848,'ADD_FAILURE':0x64df520,'SUB_LOCATION':0x648f1a0,'ADD_LOCATION':0x648f1b8}
bound=bytearray(raw)
for r in rels:
 o=r['offset'];assert r['type'] in [2,4,10]
 v=bind[r['symbol']]+r['addend']-(start+o if r['type'] in [2,4] else 0)
 bound[o:o+4]=struct.pack('<i' if r['type'] in [2,4] else '<I',v)
restored=bytearray(bound)
for r in rels:restored[r['offset']:r['offset']+4]=raw[r['offset']:r['offset']+4]
assert restored==raw
bindings={v:k for k,v in bind.items()};bindings.update(SUB_FAILURE_location=bind['SUB_LOCATION'],ADD_FAILURE_location=bind['ADD_LOCATION'])
# Symbolic payloads and low/high bounds, finite boundary partitions for decisions.
fixtures=list(itertools.product([0,1,255],itertools.product([0,1,2,(1<<32)|2,U],repeat=2),itertools.product([0,1,U],repeat=2)))
cov=set();ccov=set();records=[];cached={}
for direction,tags,caps in fixtures:
 target,seen,allins=analyze(original,start,bindings,direction,tags,caps)
 candidate,cs,cis=analyze(bytes(bound),start,bindings,direction,tags,caps)
 assert target==candidate,(direction,tags,caps,'compiler transfer mismatch')
 cov|=seen;ccov|=cs;cached[(direction,tags,caps)]=target
 assert len(target)==3 # normal, subtraction panic, syntactic addition panic
 normal=[x for x in target if x[1][-1][0] not in ['SUB_FAILURE','ADD_FAILURE']];assert len(normal)==1
 path,calls,output=normal[0]
 preferred=int(direction==1);selected=1-preferred if tags[preferred]==2 else preferred;discarded=1-selected
 expected=pack(tags[selected])+pack(caps[selected])+pack(('result-pointer',selected))+pack(('result-length',selected))
 assert output==tuple(expected)
 middle=add(('low',),('shr',('sub',('high',),('low',)),1))
 opaque=sum([pack(('opaque',j)) for j in range(4)],[])
 expected_frame=pack(('range',2))+opaque+pack(middle)+pack(('high',))+pack(direction,1)+[('tail',j) for j in range(7)]+pack(('range',0))+pack(('range',1))+opaque+pack(('low',))+pack(middle)+pack(direction,1)
 assert calls[0]==('split_join',tuple(expected_frame))
 expected_calls=1+int(tags[discarded]&0xffffffff!=2 and caps[discarded]!=0)
 assert len(calls)==expected_calls
 if expected_calls==2:assert calls[1]==('RELEASE',('result-pointer',discarded),caps[discarded],0)
 records.append(sha(repr(target).encode()))
assert cov==allins and ccov==cis
print('boundary partitions',len(fixtures),'all instructions',len(cov),len(ccov),'lengths',len(original),len(raw),flush=True)
# Mutations must disagree with the independent candidate or fail closed.
controls=[]
mutations=[
 ('low_offset',0x44ec41e,3,0x18),('high_offset',0x44ec422,3,0x20),
 ('subtraction_branch',0x44ec42c,1,0x83),('midpoint_shift',0x44ec432,2,0xe1),
 ('addition_branch',0x44ec438,1,0x83),('endpoint_offset',0x44ec441,3,8),
 ('capture_pointer',0x44ec445,3,0x10),('direction_offset',0x44ec451,3,0x31),
 ('right_tail_offset',0x44ec455,3,0x32),('left_high_destination',0x44ec498,4,0xb8),
 ('join_destination',0x44ec4e8,1,4),('direction_comparison',0x44ec520,3,0),
 ('preferred_sentinel',0x44ec526,5,3),('other_sentinel',0x44ec536,4,3),
 ('selected_copy_offset',0x44ec551,3,8),('discard_sentinel',0x44ec55c,2,3),
 ('discard_capacity_offset',0x44ec561,3,0x18),('discard_pointer_offset',0x44ec56a,3,0x18),
 ('release_slot',0x44ec570,2,0x2b),('return_pointer',0x44ec576,2,0xf0),
 ('sub_location',0x44ec585,3,0x15),('add_location',0x44ec592,3,0x20)]
probes=[(1,(0,2),(1,1)),(0,(2,0),(1,1)),(0,(0,0),(1,1)),(1,(2,0),(0,1)),(255,((1<<32)|2,2),(U,1))]
for name,va,offset,replacement in mutations:
 changed=bytearray(original);pos=va-start+offset;changed[pos]=replacement;assert changed!=original
 rejected=False
 for fixture in probes:
  try:r=analyze(bytes(changed),start,bindings,*fixture)[0];rejected=r!=cached[fixture]
  except (AssertionError,KeyError,TypeError,IndexError):rejected=True
  if rejected:break
 assert rejected,name
 controls.append(name)
for label,changed in [('truncation',original[:-1]),('extension',original+b'\x90')]:
 try:
  _,seen,allseen=analyze(changed,start,bindings,*probes[0]);rejected=seen!=allseen
 except (AssertionError,KeyError):rejected=True
 assert rejected,label
 controls.append(label)
# Independently stated arithmetic boundary results; no machine code execution.
arithmetic=[]
for low,high,expected in [(0,0,0),(0,1,0),(1,1,1),(0,U,U//2),(1,U,1+(U-1)//2),(U,U,U),(U-1,U,U-1),(8,7,None),(U,0,None)]:
 actual=low+(high-low)//2 if high>=low else None
 assert actual==expected
 if actual is not None:assert low<=actual<=high<=U
 arithmetic.append(dict(low=low,high=high,middle=actual))
def frame(a):
 f=frames[a].copy()
 for k in ['fde','cie']:
  v=f[k];f[k+'_raw']=read(v,4+int.from_bytes(read(v,4),'little')).hex()
 return f
slots=[]
for name in ['RELEASE','SUB_FAILURE','ADD_FAILURE']:
 rs=[r for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==bind[name]];assert len(rs)==1 and rs[0]['r_info_type']==8
 slots.append(dict(name=name,slot=hex(bind[name]),type=8,destination=hex(rs[0]['r_addend']),fde=frame(rs[0]['r_addend'])))
xrefs=[]
for site,dest in [(0x36a5cb2,0x457cbf0),(0x457cc9b,0x3ddba40),(0x3ddbaa8,0x3ebec70),(0x3ebed68,0x41c8750),(0x41c8938,0x41cac80),(0x41cad77,start),(0x44ec4e8,0x3b917f0)]:
 b=read(site,5);assert b[0]==0xe8 and site+5+int.from_bytes(b[1:],'little',signed=True)==dest
 xrefs.append(dict(site=hex(site),destination=hex(dest),bytes=b.hex()))
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def dump(b):return '\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(b,start))+'\n'
record=dict(target_sha256=SHA,source_sha256=sha((P/'split.rs').read_bytes()),base_commit='e2fdc2aafa92e627fe3f2b6241e9c4de3e2b3d45',reference='d448906aa',
 rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),capstone=capstone.__version__,binutils=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],flags=flags,
 range=[hex(start),hex(end)],fde=frame(start),join_fde=frame(bind['split_join']),compiler_length=len(raw),target_length=len(original),compiler_sha256=sha(raw),target_body_sha256=sha(original),bound_sha256=sha(bound),
 comparison='extent-mismatch',two_builds_identical=True,relocations=rels,bindings=bind,original_slots=slots,locations=[dict(address=hex(bind[n]),bytes=read(bind[n],24).hex()) for n in ['SUB_LOCATION','ADD_LOCATION']],xrefs=xrefs,
 boundary_partitions=len(fixtures),transfer_digest=sha('\n'.join(records).encode()),target_instructions=len(cov),compiler_instructions=len(ccov),all_instructions_visited=True,controls=controls,arithmetic_boundaries=arithmetic,
 target_execution=False,candidate_execution=False,helper_semantics_proven=False,universal_equivalence_proven=False)
for name,data in [('comparison.json',json.dumps(record,indent=2)+'\n'),('observations.txt',dump(original)),('compiler.txt',dump(bytes(bound)))]:
 if (P/name).exists():assert (P/name).read_text(encoding="utf-8")==data,name
 (OUT/name).write_text(data, encoding="utf-8")
print(json.dumps(dict(boundary_partitions=len(fixtures),controls=len(controls),arithmetic_cases=len(arithmetic),comparison=record['comparison'])))
