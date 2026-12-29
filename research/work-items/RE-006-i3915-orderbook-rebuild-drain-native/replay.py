#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline static target inspection and authored Rust execution only."""
import hashlib,io,json,os,shutil,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE=0x5a15290;END=0x5a1571d
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,cwd=None,ok=True):
 p=subprocess.run([str(x) for x in args],cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
 if ok:assert p.returncode==0,(args,p.stdout)
 return p

def decode(b,base):
 ins=list(md.disasm(b,base));assert sum(i.size for i in ins)==len(b)
 starts={i.address for i in ins}
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:assert i.operands[0].imm in starts
 return ins

def functions(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));table=e.get_section_by_name('.symtab');out={}
 for s in table.iter_symbols():
  if s['st_info']['type']!='STT_FUNC' or not s['st_size'] or not isinstance(s['st_shndx'],int):continue
  sec=e.get_section(s['st_shndx']);off=s['st_value']-sec['sh_addr'];b=sec.data()[off:off+s['st_size']];rels=[]
  for rsec in e.iter_sections():
   if rsec['sh_type']!='SHT_RELA' or rsec['sh_info']!=s['st_shndx']:continue
   st=e.get_section(rsec['sh_link'])
   for r in rsec.iter_relocations():
    if s['st_value']<=r['r_offset']<s['st_value']+s['st_size']:
     rs=st.get_symbol(r['r_info_sym']);resolved=rs.name
     if rs['st_info']['type']=='STT_SECTION':
      candidates=[q.name for q in table.iter_symbols() if q['st_shndx']==rs['st_shndx'] and q['st_info']['type']=='STT_FUNC' and q['st_value']==rs['st_value']+r['r_addend']+4]
      assert len(candidates)==1;resolved=candidates[0]
     rels.append({'offset':r['r_offset']-s['st_value'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':rs.name,'resolved_symbol':resolved})
  out[s.name]={'size':len(b),'sha256':sha(b),'hex':b.hex(),'relocations':rels}
 return out

def build(d):
 d.mkdir();lib=d/'libdrain_native.rlib'
 run(['rustc','+1.95.0','--crate-name','drain_native','--crate-type','rlib','--edition','2021','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=16','-C','embed-bitcode=yes',P/'candidate.rs','-o',lib])
 run(['ar','x',lib],cwd=d);out={}
 for f in d.glob('*.o'):out.update(functions(f))
 return out

def main():
 assert '1.95.0' in run(['rustc','+1.95.0','--version']).stdout
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
 e=ELFFile(io.BytesIO(data))
 def read(a,n):
  matches=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
  assert len(matches)==1
  s=matches[0];off=s['sh_offset']+a-s['sh_addr'];return data[off:off+n]
 fdes={}
 for f in e.get_dwarf_info().EH_CFI_entries():
  if isinstance(f,FDE):
   a=f['initial_location'];z=a+f['address_range']
   if a in [BASE,0x4ecae60,0x57f4ac0,0x57f36b0,0x5b315b0,0x5a15720,0x54bb980] or a<=0x54bb9c3<z:
    fdes[a]={'start':a,'end':z,'fde_offset':f.offset,'cie_offset':f.cie.offset,'sha256':sha(read(a,z-a)),'augmentation':f.augmentation_dict}
 assert fdes[BASE]['end']==END
 target=read(BASE,END-BASE);ins=decode(target,BASE)
 dyn={r['r_offset']:{'type':r['r_info_type'],'addend':r['r_addend'],'symbol':e.get_section(e.get_section_by_name('.rela.dyn')['sh_link']).get_symbol(r['r_info_sym']).name} for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
 calls=[]
 for i in ins:
  if i.mnemonic!='call':continue
  r={'va':i.address,'bytes':i.bytes.hex()}
  if i.operands[0].type==X86_OP_IMM:r['target']=i.operands[0].imm
  else:
   assert i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP
   slot=i.address+i.size+i.operands[0].mem.disp;r.update(slot=slot,binding=dyn[slot])
  calls.append(r)
 expected={0x5a15320:0x4ecae60,0x5a1546d:0x57f4ac0,0x5a154d3:0x57f36b0,0x5a155db:0x4ecae60,0x5a155f4:0x4ecae60,0x5a156dd:0x5b315b0,0x5a15718:0x63f0a50}
 def contract(b):
  by={i.address:i for i in decode(b,BASE)}
  for a,dst in expected.items():assert by[a].mnemonic=='call' and by[a].operands[0].imm==dst
  for a,mn,op in [(0x5a154e9,'setle','al'),(0x5a154fa,'setbe','al'),(0x5a1550b,'jbe','0x5a155e9'),(0x5a15474,'jne','0x5a15310'),(0x5a154db,'jne','0x5a155d0'),(0x5a15618,'shl','rcx, 5'),(0x5a1562d,'mov','qword ptr [rax + rcx + 0x18], r12')]:
   assert (by[a].mnemonic,by[a].op_str)==(mn,op)
 contract(target);controls=0
 for a in expected:
  changed=bytearray(target);changed[a-BASE+1]^=1
  try:contract(changed)
  except (AssertionError,KeyError):controls+=1
  else:raise AssertionError('target call mutation survived')
 for a in [0x5a154e9,0x5a154fa,0x5a1550b,0x5a15474,0x5a154db,0x5a15618,0x5a1562d]:
  changed=bytearray(target);changed[a-BASE]^=1
  try:contract(changed)
  except (AssertionError,KeyError):controls+=1
  else:raise AssertionError('target condition mutation survived')
 # Actual matcher caller to the sibling drain; target sibling forwards to its own collector.
 cf=next(v for a,v in fdes.items() if a<=0x54bb9c3<v['end'])
 caller=decode(read(cf['start'],cf['end']-cf['start']),cf['start'])
 edge=next(i for i in caller if i.address==0x54bb9c3);assert edge.mnemonic=='call' and edge.operands[0].imm==0x5a15720
 sibling=decode(read(0x5a15720,0x48d),0x5a15720)
 sibedge=next(i for i in sibling if i.address==0x5a15b6d);assert sibedge.mnemonic=='call' and sibedge.operands[0].imm==0x5b2fd20
 W=ROOT/'work/w22-drain-native';W.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(dir=W) as td:
  td=Path(td);first=build(td/'one');second=build(td/'two');assert first==second
  source=first['drain'];decode(bytes.fromhex(source['hex']),0)
  popname=next(k for k in first if 'BinaryHeap' in k and '3pop' in k);pop=first[popname];pb=bytes.fromhex(pop['hex']);native_pop=read(0x4ecae60,0x424)
  assert len(pb)==len(native_pop)==1060
  # Compare complete dependency body, with only object-declared relocation arithmetic.
  pr=pop['relocations'];assert len(pr)==2
  fields=set();bindings=[]
  for r in pr:
   assert r['type']==9 and r['addend']==-4 and r['symbol']=='memcmp';o=r['offset'];fields.update(range(o,o+4))
   displacement=0x64dfb50-4-(0x4ecae60+o)
   assert native_pop[o:o+4]==struct.pack('<i',displacement)
   assert pb[o:o+4]==b'\0'*4
   bindings.append({'offset':o,'slot':0x64dfb50,'binding':dyn[0x64dfb50]})
  assert all(a==b for i,(a,b) in enumerate(zip(pb,native_pop)) if i not in fields)
  def equal_pop(b,rs):
   assert rs==pr
   for i,(a,t) in enumerate(zip(b,native_pop)):
    if i not in fields:assert a==t
    else:assert a==0
  for i in range(len(pb)):
   b=bytearray(pb);b[i]^=1
   try:equal_pop(b,pr)
   except AssertionError:pass
   else:raise AssertionError('pop byte control survived')
  bad=[dict(r) for r in pr];bad[0]['type']=4
  try:equal_pop(pb,bad)
  except AssertionError:pass
  else:raise AssertionError('relocation control survived')
  lookup_comparisons=[]
  for target_va,size in [(0x57f36b0,283),(0x57f4ac0,455)]:
   name,helper=next((k,v) for k,v in first.items() if 'binary_search_by' in k and v['size']==size)
   hb=bytes.fromhex(helper['hex']);nb=read(target_va,size);masked=set()
   for r in helper['relocations']:
    assert r['type']==9 and r['addend']==-4 and r['symbol']=='memcmp'
    o=r['offset'];masked.update(range(o,o+4))
    assert hb[o:o+4]==b'\0'*4
    assert nb[o:o+4]==struct.pack('<i',0x64dfb50-4-target_va-o)
   assert all(a==b for i,(a,b) in enumerate(zip(hb,nb)) if i not in masked)
   root_relocation=next(r for r in source['relocations'] if r['resolved_symbol']==name)
   assert root_relocation['type']==4 and root_relocation['addend']==-4
   lookup_comparisons.append({'target_va':target_va,'size':size,'equal_outside_relocations':size-len(masked),'source_symbol':name,'root_relocation':root_relocation,'new_credit':False})
  # Root remains unmatched; retain every unplaced byte and all actual relocations.
  tests=[]
  for opt in ['0','3']:
   exe=td/f'tests-{opt}';run(['rustc','+1.95.0','--crate-name','drain_native','--edition','2021','--test','-C',f'opt-level={opt}','-C','overflow-checks=yes',P/'candidate.rs','-o',exe])
   p=run([exe,'--test-threads=1']);tests.append({'opt':opt,'passed':3});print(p.stdout.strip())
  mutations=[('inclusive','if entry.0 > *now','if entry.0 >= *now'),('membership','if !orders.contains(&entry.2)','if orders.contains(&entry.2)'),('time-direction','if entry.0 > *now','if entry.0 < *now'),('wrong-id','keys.push((entry.1,entry.2));','keys.push((entry.1,entry.2.wrapping_add(1)));'),('reverse','keys:keys.into_iter()','keys:{keys.reverse();keys.into_iter()}'),('retained-tail','unsafe {collector(','tracker.heap.clear(); unsafe {collector(')]
  mutation_results=[]
  for name,old,new in mutations:
   src=(P/'candidate.rs').read_text(encoding="utf-8");assert src.count(old)==1
   d=td/name;d.mkdir();(d/'candidate.rs').write_text(src.replace(old,new), encoding="utf-8");shutil.copyfile(P/'tests.rs',d/'tests.rs')
   exe=d/'test';run(['rustc','+1.95.0','--edition','2021','--test','-C','opt-level=2',d/'candidate.rs','-o',exe]);p=run([exe,'--test-threads=1'],ok=False)
   assert p.returncode!=0 and 'test result: FAILED' in p.stdout,(name,p.stdout)
   mutation_results.append(name)
  record={'artifact':PIN,'fde':fdes[BASE],'target_hex':target.hex(),'target_calls':calls,'related_fdes':list(fdes.values()),'ownership_edges':[{'va':edge.address,'bytes':edge.bytes.hex(),'target':0x5a15720},{'va':sibedge.address,'bytes':sibedge.bytes.hex(),'target':0x5b2fd20}], 'source':source,'root_comparison':{'mode':'extent-mismatch','source_length':source['size'],'target_length':len(target),'masks':[],'identity':False},'helpers':{k:v for k,v in first.items() if 'search' in k or k==popname},'lookup_comparisons':lookup_comparisons,'pop_comparison':{'outside_relocations_equal':1052,'length':1060,'bindings':bindings,'new_credit':False},'controls':{'target_contract':controls,'pop_byte':1060,'pop_relocation':1,'source_mutants':mutation_results,'tests':tests},'tools':{'rustc':run(['rustc','+1.95.0','--version']).stdout.strip(),'capstone':capstone.__version__,'python':sys.version.split()[0],'ar':run(['ar','--version']).stdout.splitlines()[0]}}
  text=json.dumps(record,indent=2)+'\n'
  if '--capture' in sys.argv:(P/'records.json').write_text(text, encoding="utf-8")
  else:assert json.loads((P/'records.json').read_text(encoding="utf-8"))==record,'retained comparison drift'
  print(f"complete drain: source={source['size']} target={len(target)}; extent mismatch retained; two builds equal")
  print(f"pop dependency: 1052/1052 non-relocation bytes; 2 checked memcmp bindings (prior recovery, no new credit)")
  print(f"controls: {controls} native, 1060 pop bytes, 1 relocation, {len(mutation_results)} compiled mutants rejected")
 if '--capture' not in sys.argv:
  for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
   digest,path=line.split(None,1);assert sha((P/path.lstrip('*')).read_bytes())==digest,path
  print('MANIFEST.sha256 verified')
if __name__=='__main__':main()
