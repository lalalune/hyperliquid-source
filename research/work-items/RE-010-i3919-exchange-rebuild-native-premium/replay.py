#!/usr/bin/env python3
"""Static target inspection; execute only independently compiled Rust fixtures."""
import argparse, hashlib, io, json, pathlib, random, shutil, struct, subprocess, tempfile
ARGS=argparse.ArgumentParser()
ARGS.add_argument("--record",action="store_true",help="write newly reviewed evidence; all checks still run")
RECORD=ARGS.parse_args().record
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P=pathlib.Path(__file__).resolve().parent
ROOT=next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x44d9060,0x44d9504
H=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.run(args,check=True,capture_output=True,**kw)
def persist(name,value):
 b=(json.dumps(value,indent=2,sort_keys=True)+'\n').encode() if not isinstance(value,bytes) else value
 f=P/name
 if f.exists() and not RECORD: assert f.read_bytes()==b, f'changed evidence: {name}'
 else: f.write_bytes(b)
def decode(b,start):
 c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
 rows=list(c.disasm(b,start));assert sum(i.size for i in rows)==len(b)
 return rows

def expected(v,mutant=None):
 asset,oracle,a,b,d,mode,m,s,changed,once,invalid=v
 out=[0x0123456789abcdef,0xfedcba9876543210,0x1122334455667788];events=[]
 def fault(kind,ix,n):return [0,*out,*events,20+kind,ix,n]
 if invalid:return fault(0,asset%10000,asset%10000+(invalid!=2))
 if d>=7:return fault(1,d,7)
 ref=float(oracle)/10.**(6-d)
 if ref==0:
  if once:events.append(14)
  out[1]=0
  if mutant=='clear-absence':out[0]=out[2]=0
  return [1,*out,*events]
 if m>=3:
  events += [10,11]
  if m==6:return fault(2,3,3)
 events += [12]
 if mutant=='short-circuit' and a==0:
  out[1]=0;return [1,*out,*events]
 events += [13]
 if a==0 or b==0:
  out[1]=0
  if mutant=='clear-absence':out[0]=out[2]=0
  return [1,*out,*events]
 if changed!=255 and mutant!='cached-decimals':d=changed
 if d>=7:return fault(1,d,7)
 x,y=float(a)/10.**(6-d),float(b)/10.**(6-d)
 if mutant=='mode':mode=not mode
 value=(max(x-ref,0.)-max(-(y-ref),0.))/ref if mode else ((x+y)*.5)/ref-1.
 member=s in (1,3,4,5) or (s==2 and mutant=='stale-key')
 if mutant=='clamp-first':value=min(.5,max(-.5,value))
 if member:value/=100.
 value=min(.5,max(-.5,value))
 out=[struct.unpack('<Q',struct.pack('<d',value))[0],a,b]
 return [1,*out,*events]

def fixtures():
 rng=random.Random(391920115);out=[]
 keys=[7,10007,2**63+17,2**64-10001]
 values=[0,1,2,999,1000,1001,2**53-1,2**53,2**53+1,2**63,2**64-1]
 for d in range(7):
  for mode in (0,1,255):
   for m in range(7):
    for s in range(6):
     for n in range(8):
      out.append([rng.choice(keys),rng.choice(values),rng.choice(values),rng.choice(values),d,mode,m,s,255,n%2,0])
 # Order/fault/re-read and exact boundaries are deliberate controls.
 for invalid in (0,1,2):
  for d in (0,6,7,255):
   for changed in (0,6,7,255):
    for oracle in (0,1,1000):
     for m in (0,1,3,6):
      out.append([10007,oracle,1001,999,d,1,m,4,changed,1,invalid])
 for key in (0,2**64-1):
  for s in (0,1,2,3):
   for m in range(7):out.append([key,1000,2000,1000,6,1,m,s,255,0,0])
 return out

def main():
 # Manifest check is independent of the target and compiler comparison.
 manifest=P/'MANIFEST.sha256'
 if manifest.exists():
  for line in manifest.read_text(encoding="utf-8").splitlines():
   digest,name=line.split('  ',1);assert H((P/name).read_bytes())==digest,name
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert H(data)==PIN
 elf=ELFFile(io.BytesIO(data))
 def read(va,n):
  for seg in elf.iter_segments():
   if seg['p_type']=='PT_LOAD' and seg['p_vaddr']<=va and va+n<=seg['p_vaddr']+seg['p_filesz']:
    o=seg['p_offset']+va-seg['p_vaddr'];return data[o:o+n]
  raise ValueError(hex(va))
 fdes={f['initial_location']:f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 fde=fdes[START];assert START+fde['address_range']==END
 body=read(START,END-START);rows=decode(body,START);byaddr={i.address:i for i in rows}
 relocs={}
 for section in elf.iter_sections():
  if section['sh_type']=='SHT_RELA':
   for r in section.iter_relocations():relocs[r['r_offset']]=dict(r.entry)
 calls=[];refs=[];edges=[]
 for i in rows:
  if i.mnemonic.startswith('j'):
   dest=i.operands[0].imm;assert dest in byaddr;edges.append([hex(i.address),i.mnemonic,hex(dest)])
  for op in i.operands:
   if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
    va=i.address+i.size+op.mem.disp
    r={'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'address':hex(va),'bytes':read(va,max(op.size,8)).hex()}
    if va in relocs:r['relocation']=relocs[va]
    refs.append(r)
  if i.mnemonic=='call':
   if i.operands[0].type==X86_OP_IMM:calls.append({'site':hex(i.address),'target':hex(i.operands[0].imm),'kind':'direct'})
   else:
    va=i.address+i.size+i.operands[0].mem.disp
    calls.append({'site':hex(i.address),'slot':hex(va),'stored':hex(struct.unpack('<Q',read(va,8))[0]),'relocation':relocs.get(va),'kind':'indirect'})
 # Caller is independently decoded from its FDE, not a search in arbitrary bytes.
 caller=fdes[0x24e5d00];caller_rows=decode(read(0x24e5d00,caller['address_range']),0x24e5d00)
 xrefs=[]
 for i in caller_rows:
  if i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
   slot=i.address+i.size+i.operands[0].mem.disp
   if slot==0x64e5f70:
    assert relocs[slot]['r_info_type']==8 and relocs[slot]['r_addend']==START
    xrefs.append({'site':hex(i.address),'slot':hex(slot),'target':hex(START),'relocation':relocs.get(slot)})
 assert xrefs
 # Exact selected semantic operands, separately enforced without the whole-body hash.
 addresses=[0x44d9081,0x44d909a,0x44d90a6,0x44d90c0,0x44d90c6,0x44d912e,
 0x44d9147,0x44d9153,0x44d9164,0x44d916b,0x44d9172,0x44d9185,
 0x44d918a,0x44d918e,0x44d91a4,0x44d91ac,0x44d91c1,0x44d91d7,
 0x44d91ec,0x44d91f4,0x44d9201,0x44d9211,0x44d9228,0x44d9238,
 0x44d92b0,0x44d92c4,0x44d92d0,0x44d92d4,0x44d93c7,0x44d93e5,
 0x44d93ea,0x44d9406,0x44d9413,0x44d941a,0x44d9441,0x44d944b,
 0x44d9457,0x44d945b,0x44d945f,0x44d946c]
 facts=[{'address':hex(a),'mnemonic':byaddr[a].mnemonic,'operands':byaddr[a].op_str,'bytes':byaddr[a].bytes.hex()} for a in addresses]
 persist('facts.json',facts)
 def check_facts(blob):
  c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
  for f in json.loads((P/'facts.json').read_text(encoding="utf-8")):
   a=int(f['address'],16);r=list(c.disasm(blob[a-START:a-START+15],a,count=1))
   assert r and (r[0].mnemonic,r[0].op_str)==(f['mnemonic'],f['operands']),f['address']
 check_facts(body)
 killed=[]
 for a in addresses:
  altered=bytearray(body);altered[a-START+byaddr[a].size-1]^=1
  try:check_facts(altered)
  except AssertionError:killed.append(hex(a))
  else:raise AssertionError('undetected static mutation')
 persist('target.hex',(body.hex()+'\n').encode())
 persist('observations.tsv',('address\tbytes\tinstruction\n'+'\n'.join(f"{f['address']}\t{f['bytes']}\t{f['mnemonic']} {f['operands']}" for f in facts)+'\n').encode())
 report={'artifact_sha256':PIN,'target':{'start':hex(START),'end':hex(END),'bytes':len(body),'sha256':H(body),'fde_offset':hex(fde.offset),'instructions':len(rows),'calls':calls,'rip_references':refs,'branches':edges,'body_relocations':[r for a,r in relocs.items() if START<=a<END]},'caller':{'start':hex(0x24e5d00),'end':hex(0x24e5d00+caller['address_range']),'xrefs':xrefs},'static_corruptions_rejected':killed}
 cases=fixtures();fixture=''.join(' '.join(map(str,v))+'\n' for v in cases).encode()
 expected_rows=[expected(v) for v in cases]
 expected_text=''.join(' '.join(map(str,v))+'\n' for v in expected_rows).encode()
 report['native_scale_table']={'address':'0x7bb520','bytes':read(0x7bb520,56).hex()}
 assert struct.unpack('<7d',read(0x7bb520,56))==(1.,10.,100.,1000.,10000.,100000.,1000000.)
 report['fixture']={'count':len(cases),'sha256':H(fixture),'expected_sha256':H(expected_text),'faults':sum(v[0]==0 for v in expected_rows)}
 report['semantic_mutants']={m:sum(expected(v,m)!=e for v,e in zip(cases,expected_rows)) for m in ('clear-absence','short-circuit','cached-decimals','mode','stale-key','clamp-first')}
 assert all(report['semantic_mutants'].values())
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='premium-',dir=ROOT/'work') as td:
  w=pathlib.Path(td)
  report['rustc']=run(['rustc','+1.95.0','--version','--verbose']).stdout.decode()
  report['tools']={'capstone':capstone.__version__,'objdump':run(['objdump','--version']).stdout.decode().splitlines()[0]}
  for opt in (0,3):
   binary=w/f'check{opt}'
   run(['rustc','+1.95.0','--edition=2024','-C',f'opt-level={opt}','-C','codegen-units=1',str(P/'check.rs'),'-o',str(binary)])
   result=run([str(binary)],input=fixture).stdout
   if result!=expected_text:
    got=result.decode().splitlines();want=expected_text.decode().splitlines()
    for n,(a,b) in enumerate(zip(got,want)):
     if a!=b:raise AssertionError((opt,n,cases[n],a,b))
    raise AssertionError('output length')
  # Execute source mutants, not merely changes to reference expectations.
  source=(P/'recovery.rs').read_text(encoding="utf-8")
  mutants={
   'short-circuit':('let second = premium_impact', 'if first == 0 { write(out.add(1),0); return out; }\n        let second = premium_impact'),
   'clear-absence':('write(out.add(1), 0);','write(out,0); write(out.add(2),0); write(out.add(1), 0);'),
   'wrong-divisor':('value /= 100.;','value /= 10.;'),
   'tag-exact-one':('hit.tag & 1 == 0','hit.tag != 1'),
  }
  report['rust_mutants']={}
  for label,(old,new) in mutants.items():
   assert old in source
   mdir=w/label;mdir.mkdir()
   (mdir/'recovery.rs').write_text(source.replace(old,new), encoding="utf-8")
   shutil.copyfile(P/'check.rs',mdir/'check.rs')
   binary=mdir/'check'
   run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3',str(mdir/'check.rs'),'-o',str(binary)])
   output=run([str(binary)],input=fixture).stdout.splitlines()
   assert len(output)==len(cases)
   mismatches=sum(a!=b for a,b in zip(output,expected_text.splitlines()))
   assert mismatches>0,label
   report['rust_mutants'][label]=mismatches
  objects=[]
  for n in range(2):
   obj=w/f'candidate{n}.o'
   run(['rustc','+1.95.0','--edition=2024','--crate-name','native_premium_candidate','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','codegen-units=1','--remap-path-prefix',str(P)+'=/packet',str(P/'recovery.rs'),'-o',str(obj)])
   objects.append(obj.read_bytes())
  assert objects[0]==objects[1]
  oe=ELFFile(io.BytesIO(objects[0]));sym=oe.get_section_by_name('.symtab').get_symbol_by_name('native_premium')[0]
  sec=oe.get_section(sym['st_shndx']);candidate=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
  relocations=[]
  for s in oe.iter_sections():
   if s['sh_type']=='SHT_RELA' and s['sh_info']==sym['st_shndx']:
    symbols=oe.get_section(s['sh_link'])
    for r in s.iter_relocations():
     rs=symbols.get_symbol(r['r_info_sym']);entry={'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':rs.name}
     if isinstance(rs['st_shndx'],int):
      targetsec=oe.get_section(rs['st_shndx']);entry['section']=targetsec.name
      # Data constants in this object; preserve exact constant sections, not shared registry hashes.
      if not targetsec['sh_flags']&4:entry['symbol_value']=rs['st_value'];entry['constant_hex']=targetsec.data()[rs['st_value']:rs['st_value']+(16 if targetsec.name.endswith('16') else 8)].hex()
     relocations.append(entry)
  report['candidate']={'bytes':len(candidate),'sha256':H(candidate),'raw_equal':candidate==body,'first_difference':next((i for i,(a,b) in enumerate(zip(body,candidate)) if a!=b),None),'object_reproducible':True,'relocations':relocations,'instructions':len(decode(candidate,0)), 'calls':[{'offset':hex(i.address),'instruction':i.mnemonic+' '+i.op_str} for i in decode(candidate,0) if i.mnemonic=='call'],'normalization':'none; complete extents, no aligned percentage'}
  persist('compiler.hex',(candidate.hex()+'\n').encode())
 report['checks']={'O0':len(cases),'O3':len(cases),'target_executed':False,'target_emulated':False}
 persist('report.json',report)
 print(json.dumps({'cases_each_O0_O3':len(cases),'target_bytes':len(body),'candidate_bytes':report['candidate']['bytes'],'raw_equal':report['candidate']['raw_equal'],'static_controls':len(killed),'semantic_mutants':report['semantic_mutants']},sort_keys=True))
if __name__=='__main__':main()
