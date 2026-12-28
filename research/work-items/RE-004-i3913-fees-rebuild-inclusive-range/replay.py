#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
from pathlib import Path
import hashlib,io,json,struct,subprocess,sys
import capstone
from elftools.elf.elffile import ELFFile
from transfer import analyze
P=Path(__file__).resolve().parent;ROOT=P.parents[2];OUT=ROOT/'work/worker28/inclusive-range';OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha(blob)==SHA
e=ELFFile(io.BytesIO(blob))
def read(a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
_,fs,_=fde_extents(blob);frames={f['start']:f for f in fs}
start,end=0x41cac80,0x41cad7e;assert frames[start]['end']==end
original=read(start,end-start)
flags=['--edition','2024','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','relocation-model=static']
def build(n):
 obj=OUT/f'build{n}.o';subprocess.run(['rustc','+1.95.0',*flags,str(P/'range.rs'),'-o',str(obj)],check=True)
 f=ELFFile(io.BytesIO(obj.read_bytes()));sym=f.get_section_by_name('.symtab').get_symbol_by_name('fee_inclusive')[0];sec=f.get_section(sym['st_shndx']);raw=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rs=f.get_section_by_name('.rela'+sec.name);st=f.get_section(rs['sh_link'])
 rel=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=st.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
 return raw,rel
raw,rels=build(1);assert (raw,rels)==build(2)
bind={'tls_cell':0x5bbd780,'REGISTRY':0x64e4e70,'traverse':0x3ebfdb0,'maximal':0x44ec410}
bound=bytearray(raw)
for r in rels:
 assert r['type'] in [2,4] and r['addend']==-4
 o=r['offset'];bound[o:o+4]=struct.pack('<i',bind[r['symbol']]+r['addend']-(start+o))
restored=bytearray(bound)
for r in rels:restored[r['offset']:r['offset']+4]=raw[r['offset']:r['offset']+4]
assert restored==raw
bindings={v:k for k,v in bind.items()}
target,ni=analyze(original,start,bindings);candidate,nc=analyze(bytes(bound),start,bindings)
(OUT/'target-paths.txt').write_text(repr(target), encoding="utf-8");(OUT/'compiler-paths.txt').write_text(repr(candidate), encoding="utf-8")
assert target==candidate,'symbolic path mismatch; see work/worker28/inclusive-range/'
print('symbolic paths',len(target),'instructions',ni,nc,'lengths',len(original),len(raw))
# Corrupt decoded control/data operands; reject semantic differences or unsupported forms.
controls=[]
for name,va,offset,replacement in [
 ('signed_order',0x41cac94,0,b'\x7f'),
 ('equal_range_rejected',0x41cac94,0,b'\x73'),
 ('exhausted_offset',0x41cac96,2,b'\x11'),
 ('max_endpoint_off_by_one',0x41cac9c,3,b'\xfe'),
 ('empty_result_tag',0x41cad0a,3,b'\x03'),
 ('range_origin_wrong',0x41cacc4,4,b'\x18'),
 ('origin_pointer_wrong',0x41cacbf,4,b'\x18'),
 ('capture_first_source',0x41cacce,3,b'\x0a'),
 ('capture_second_source',0x41cacd2,3,b'\x18'),
 ('capture_third_source',0x41cacd6,3,b'\x18'),
 ('capture_last_source',0x41cacea,3,b'\x28'),
 ('tls_argument',0x41cacf3,1,b'\xf6'),
 ('worker_cell_offset',0x41cad02,2,b'\x18'),
 ('registry_capacity_offset',0x41cad1c,3,b'\x10'),
 ('count_max_comparison',0x41cad25,3,b'\xfe'),
 ('minimum_chunk',0x41cad38,2,b'\x02'),
 ('base_index',0x41cad46,2,b'\xc0'),
 ('wrong_traversal_callee',0x41cad4c,1,b'\x60'),
 ('wrong_maximal_callee',0x41cad77,1,b'\x95'),
 ('wrong_return',0x41cad55,2,b'\xf0'),
]:
 changed=bytearray(original);pos=va-start+offset;changed[pos:pos+len(replacement)]=replacement;assert changed!=original
 try: rejected=analyze(bytes(changed),start,bindings)[0]!=candidate
 except (AssertionError,KeyError,TypeError,IndexError):rejected=True
 assert rejected,name
 controls.append(name)
for label,changed in [('truncation',original[:-1]),('extension',original+b'\x90')]:
 try:analyze(changed,start,bindings)
 except (AssertionError,KeyError):pass
 else:raise AssertionError(label)
 controls.append(label)
# Arithmetic boundary checks of the recovered contract, not target execution.
# The ordinary count equals inclusive cardinality; MAX endpoint must dispatch
# separately even for the singleton MAX..=MAX.
U=(1<<64)-1
boundary=[]
for a,b,ex,route,count in [
 (0,0,0,'ordinary',1),(1,10_000_000,0,'ordinary',10_000_000),
 (U-1,U-1,0,'ordinary',1),(0,U-1,0,'ordinary',U),
 (0,U,0,'maximal',None),(U,U,0,'maximal',None),
 (1,0,0,'empty',None),(U,0,0,'empty',None),
 (0,0,1,'empty',None),(0,U,255,'empty',None)]:
 actual='empty' if a>b or ex else 'maximal' if b==U else 'ordinary'
 assert actual==route
 if route=='ordinary':
  assert max(0,b+1-a)==count==b-a+1
  if count<=sys.maxsize: assert len(range(a,b+1))==count
  for available in [0,1,U]:assert max(available,int(count==U))==(1 if count==U and available==0 else available)
 boundary.append(dict(first=a,last=b,exhausted=ex,route=route,count=count))
# Original FDEs and actual GOT relocation are independent boundary/data evidence.
def frame(a):
 f=frames[a].copy()
 for k in ['fde','cie']:
  v=f[k];f[k+'_raw']=read(v,4+int.from_bytes(read(v,4),'little')).hex()
 return f
slot=[r for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==bind['REGISTRY']]
assert len(slot)==1 and slot[0]['r_info_type']==8
registry=slot[0]['r_addend']
xrefs=[]
for site,dest in [(0x36a5cb2,0x457cbf0),(0x457cc9b,0x3ddba40),(0x3ddbaa8,0x3ebec70),(0x3ebed68,0x41c8750),(0x41c8938,start)]:
 b=read(site,5);assert b[0]==0xe8 and site+5+int.from_bytes(b[1:],'little',signed=True)==dest,(hex(site),b.hex())
 xrefs.append(dict(site=hex(site),destination=hex(dest),bytes=b.hex()))
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def dump(b):return '\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in cs.disasm(b,start))+'\n'
record=dict(target_sha256=SHA,source_sha256=sha((P/'range.rs').read_bytes()),
 reference_commit='a59094165b91ad3b28536dc0fabc27d3d849ce8c',
 rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
 tools=dict(capstone=capstone.__version__,objdump=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]),
 build_flags=flags,range=[hex(start),hex(end)],fde=frame(start),
 compiler_length=len(raw),target_length=len(original),compiler_sha256=sha(raw),target_body_sha256=sha(original),
 bound_sha256=sha(bound),comparison='extent-mismatch',two_builds_identical=True,relocations=rels,bindings=bind,
 got=dict(slot=hex(bind['REGISTRY']),type=8,addend=hex(registry)),
 helpers=[frame(a) for a in [bind['tls_cell'],registry,bind['traverse'],bind['maximal']]],xrefs=xrefs,
 symbolic=dict(paths=len(target),target_instructions=ni,compiler_instructions=nc,all_instructions_reached=True,
 call_states_equal=True,return_state_equal=True,capture_bytes=56),controls=controls,boundaries=boundary,
 target_execution=False,candidate_execution=False,helper_semantics_proven=False)
for name,data in [('comparison.json',json.dumps(record,indent=2)+'\n'),('observations.txt',dump(original)),('compiler.txt',dump(bytes(bound)))]:
 if (P/name).exists():assert (P/name).read_text(encoding="utf-8")==data,name
 (OUT/name).write_text(data, encoding="utf-8")
print(json.dumps(dict(paths=len(target),controls=len(controls),boundary_cases=len(boundary),comparison=record['comparison'])))
