#!/usr/bin/env python3
"""Rebuild existing MIT Rust; independently resolve selected fee-floor references.
No captured or rebuilt executable is run. Only authentic object relocations change.
"""
from pathlib import Path
import hashlib, io, json, os, struct, subprocess
from elftools.elf.elffile import ELFFile
import capstone
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
OUT=ROOT/'work/worker28/solvency-refs'
OUT.mkdir(parents=True,exist_ok=True)
PRIOR=ROOT/'research/work-items/RE-004-node115-solvency-byte-match'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x36a58d0,0x36a5d40
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(blob)==SHA
elf=ELFFile(io.BytesIO(blob))
def read(va,n):
 for s in elf.iter_sections():
  a=s['sh_addr']
  if s['sh_type']!='SHT_NOBITS' and a<=va and va+n<=a+s['sh_size']:
   return s.data()[va-a:va-a+n]
 raise AssertionError(hex(va))
def fde(va):
 h=elf.get_section_by_name('.eh_frame_hdr'); b=h.data(); base=h['sh_addr']
 assert b[:4]==bytes.fromhex('011b033b')
 lo,hi=0,struct.unpack_from('<I',b,8)[0]
 while lo<hi:
  mid=(lo+hi)//2
  if base+struct.unpack_from('<i',b,12+8*mid)[0]<va:lo=mid+1
  else:hi=mid
 s,r=struct.unpack_from('<ii',b,12+8*lo); assert base+s==va
 addr=base+r; raw=read(addr,4+int.from_bytes(read(addr,4),'little'))
 cie=addr+4-int.from_bytes(raw[4:8],'little')
 cr=read(cie,4+int.from_bytes(read(cie,4),'little'))
 assert b'\x1b' in cr
 if b'zR\0' not in cr:
  import sys
  sys.path.insert(0,str(ROOT/'tools'))
  from fde_extents import fde_extents
  _, records, _ = fde_extents(blob)
  parsed = [r for r in records if r['start']==va]
  assert len(parsed)==1 and parsed[0]['end']==va+int.from_bytes(raw[12:16],'little')
 assert addr+8+int.from_bytes(raw[8:12],'little',signed=True)==va
 return {'va':hex(addr),'raw':raw.hex(),'cie_va':hex(cie),'cie_raw':cr.hex(),'end':va+int.from_bytes(raw[12:16],'little')}
frame=fde(START); assert frame['end']==END

def build(label):
 dest=OUT/label
 env=os.environ.copy();env.update(CARGO_TARGET_DIR=str(dest),CARGO_BUILD_JOBS='2',RUSTFLAGS='-C save-temps')
 cmd=['cargo','+1.95.0','build','--offline','--locked','--release','-j','2','--manifest-path',str(PRIOR/'Cargo.toml')]
 r=subprocess.run(cmd,cwd=ROOT,env=env,capture_output=True,text=True)
 (OUT/(label+'.log')).write_text(r.stdout+r.stderr, encoding="utf-8");assert r.returncode==0,r.stderr
 for p in sorted((dest/'release/deps').glob('node115_solvency_match*.o')):
  data=p.read_bytes()
  if not data.startswith(b'\x7fELF'):continue
  e=ELFFile(io.BytesIO(data)); sy=e.get_section_by_name('.symtab')
  for sym in sy.iter_symbols():
   if sym.name!='net_fee_solvency_36a58d0' or not isinstance(sym['st_shndx'],int):continue
   sec=e.get_section(sym['st_shndx']);off=sym['st_value'];size=sym['st_size'];body=sec.data()[off:off+size]
   rel=e.get_section_by_name('.rela'+sec.name); st=e.get_section(rel['sh_link']); rows=[]
   for rr in rel.iter_relocations():
    if not off<=rr['r_offset']<off+size:continue
    symbol=st.get_symbol(rr['r_info_sym']); value=None
    if isinstance(symbol['st_shndx'],int):
     ss=e.get_section(symbol['st_shndx']); value=ss.data()[symbol['st_value']:]
    rows.append({'offset':rr['r_offset']-off,'type':rr['r_info_type'],'addend':rr['r_addend'],'symbol':symbol.name,'data':value})
   return body,rows
 raise AssertionError('no compiler body')
raw,rels=build('build1');raw2,rels2=build('build2')
assert raw==raw2 and rels==rels2 and raw==(PRIOR/'bodies.bin').read_bytes()
assert len(raw)==END-START==1136 and len(rels)==34

# Independent candidate discovery: no fee-owner displacement reads occur here.
ro=elf.get_section_by_name('.rodata');rb=ro.data();ra=ro['sh_addr']
def candidates(key,alignment=8):
 out=[];pos=0
 while (pos:=rb.find(key,pos))>=0:
  if (ra+pos)%alignment==0:out.append(ra+pos)
  pos+=1
 return out
floor=struct.pack('<d',5e-6); scales=struct.pack('<6d',1.,.2,6.,.1,2.,40.)
floors=candidates(floor);arrays=candidates(scales)
assert len(floors)==len(arrays)==1
# A separately reconstructed helper authenticates the FMA entry. Credit belongs
# to that dependency packet; this packet establishes its fee-owner references.
deps=json.loads((ROOT/'research/byte-windows/dep-other.json').read_text(encoding="utf-8"))
if isinstance(deps,dict):deps=deps['windows']
fm=[r for r in deps if r.get('id')=='node115-std-63f0210'];assert len(fm)==1
fm=fm[0];spec=fm['source'];fma= fm['start']
fb=(ROOT/spec['path']).read_bytes()[spec.get('offset',0):spec.get('offset',0)+spec['length']]
assert sha(fb)==spec['body_sha256']==fm['target_body_sha256']
assert fb==read(fma,fm['end']-fma) and fde(fma)['end']==fm['end']
slots=[r['r_offset'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8 and r['r_addend']==fma]
assert len(slots)==1
predicted=[];residual=[]
placed=bytearray(raw)
for r in rels:
 symbol_address=None;basis=None
 data=r['data']; name=r['symbol']
 if r['type']==9 and ('fma'==name or name.endswith('3fma')):
  symbol_address=slots[0];basis='unique RELATIVE GOT slot for independently source-built FMA entry'
 elif r['type']==2 and data is not None:
  if data.startswith(floor):symbol_address=floors[0];basis='unique aligned binary64 5e-6 literal'
  elif data.startswith(scales):symbol_address=arrays[0];basis='unique complete six-scale array'
 row={k:v for k,v in r.items() if k!='data'}
 if symbol_address is None:residual.append(row);continue
 displacement=symbol_address+r['addend']-(START+r['offset'])
 encoded=struct.pack('<i',displacement)
 placed[r['offset']:r['offset']+4]=encoded
 row.update(symbol_address=hex(symbol_address),effective_address=hex(symbol_address+r['addend']+4),basis=basis,encoded=encoded.hex())
 predicted.append(row)
assert len(predicted)==14 and len(residual)==20
# Only after freezing predictions compare the held-out owner bytes.
body=read(START,END-START)
mask={i for r in residual for i in range(r['offset'],r['offset']+4)}
assert all(placed[i]==body[i] for i in range(len(body)) if i not in mask)
assert all(placed[r['offset']:r['offset']+4]==body[r['offset']:r['offset']+4] for r in predicted)
restored=bytearray(placed)
for r in predicted:restored[r['offset']:r['offset']+4]=raw[r['offset']:r['offset']+4]
assert restored==raw
# Perturb every predicted destination and every one of its encoded bytes.
controls=[]
for r in predicted:
 off=r['offset'];wrong=struct.pack('<i',int(r['symbol_address'],16)+8+r['addend']-(START+off))
 assert wrong!=body[off:off+4]
 for j in range(4):
  wrongbyte=placed[off+j]^1;assert wrongbyte!=body[off+j]
 controls.append({'offset':off,'destination_plus_8_rejected':True,'four_single_byte_controls_rejected':4})
# Deliberately substitute an adjacent scale-array member and a duplicate scalar.
assert struct.pack('<i',arrays[0]+8-4-(START+886))!=body[886:890]
assert len(candidates(struct.pack('<d',1.)))>1
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
ins=list(cs.disasm(body,START));starts={i.address for i in ins}
assert sum(i.size for i in ins)==len(body)
for i in ins:
 if i.mnemonic.startswith('j'):assert int(i.op_str,16) in starts
for r in rels:
 matches=[i for i in ins if i.address+i.disp_offset==START+r['offset'] and (i.disp_size==4 or (bytes(i.bytes[:4])==bytes.fromhex('660f1005') and i.size==8 and i.disp_offset==4)) or i.address+i.imm_offset==START+r['offset'] and i.imm_size==4]
 assert len(matches)==1,(r,[(hex(i.address),i.mnemonic,i.disp_offset,i.disp_size,i.imm_offset,i.imm_size) for i in ins if i.address<=START+r["offset"]<i.address+i.size])
assert len(body[:-1])!=END-START
calls=[]
for site in [0x36a2e1c,0x36a2eba]:
 b=read(site,5);assert b[0]==0xe8 and site+5+int.from_bytes(b[1:],'little',signed=True)==START
 calls.append({'site':hex(site),'hex':b.hex()})
record=dict(target_sha256=SHA,source_commit='1adeb7f9141e8f00ffc700769619bc631a1c700f',
 rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
 source_path=str((PRIOR/'src/lib.rs').relative_to(ROOT)),source_sha256=sha((PRIOR/'src/lib.rs').read_bytes()),
 compiler_body_sha256=sha(raw),placed_body_sha256=sha(placed),target_body_sha256=sha(body),
 range=[hex(START),hex(END)],fde=frame,instruction_count=len(ins),callers=calls,
 raw_equal_before=sum(a==b for a,b in zip(raw,body)),raw_equal_after=sum(a==b for a,b in zip(placed,body)),
 total_bytes=len(body),resolved_relocations=len(predicted),residual_relocations=len(residual),residual_mask_bytes=len(mask),
 unmasked_equal_bytes=len(body)-len(mask),raw_equal=False,predictions=predicted,residual=residual,
 independent_anchors={'floor':list(map(hex,floors)),'scale_array':list(map(hex,arrays)),'fma_entry':hex(fma),'fma_slots':list(map(hex,slots)),'fma_dependency_evidence':fm['evidence']},
 controls=controls,two_builds_identical=True,relocation_reversal_exact=True,captured_execution=False,
 tools={'capstone':capstone.__version__,'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]},
 limitations=['Second-pass helper in prior Rust is a stand-in, not recovered behavior','LazyLock payload and initializer not reconstructed','20 unresolved operand references remain','source-built FMA dispatcher does not establish runtime FP environment','No whole-function raw identity or fee-component gate'])
if (P/'comparison.json').exists():
 archived=json.loads((P/'comparison.json').read_text(encoding="utf-8"))
 for key in ['compiler_body_sha256','placed_body_sha256','target_body_sha256','raw_equal_before','raw_equal_after','resolved_relocations','residual_relocations','unmasked_equal_bytes','predictions','residual']:
  assert archived[key]==record[key],key
 assert (P/'partial.bin').read_bytes()==placed
(OUT/'comparison.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
(OUT/'partial.bin').write_bytes(placed)
(OUT/'observations.txt').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins if any(i.address <= START+r['offset'] < i.address+i.size for r in predicted))+'\n', encoding="utf-8")
(OUT/'target-disassembly.txt').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins)+'\n', encoding="utf-8")
print(json.dumps({k:record[k] for k in ['total_bytes','raw_equal_before','raw_equal_after','resolved_relocations','residual_relocations','unmasked_equal_bytes']},indent=2))
