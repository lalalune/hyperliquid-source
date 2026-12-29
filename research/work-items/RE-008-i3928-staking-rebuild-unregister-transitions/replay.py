#!/usr/bin/env python3
"""No-argument offline replay. Reads captured ELF only; executes authored Rust tests."""
import hashlib, importlib.util, io, json, shutil, subprocess
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OUT=ROOT/'work/w36/unregister-transitions'
SRC=ROOT/'src/node115-validator-unregister'
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS={
 0x3c3dacd:'48837b2000', 0x3c3dadc:'6641c704244401',
 0x3c3df4e:'e82d780a00',
 0x3c3e2b9:'e8923d9200',
 0x3c3e462:'4883f820',0x3c3e466:'0f92c2',0x3c3e46e:'0f85ce000000',
 0x3c3e5d7:'e8b43b9200',0x3c3e5f2:'4883f820',0x3c3e5f6:'0f92c2',0x3c3e5fe:'0f856a010000',
 0x3c3e77b:'e82084ffff',0x3c3e788:'6641c70424a201',
 0x3ce57b9:'e882cdc1ff',0x3ce57c8:'4883f820',0x3ce57cc:'0f92c2',
 0x3ce57d4:'0f85f4010000',0x3ce5843:'e888228700',0x3ce584c:'750c',
}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,cwd=ROOT):
 p=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 if p.returncode:raise RuntimeError((args,p.returncode,p.stdout))
 return p.stdout

def code(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));st=e.get_section_by_name('.symtab');result=[]
 for s in st.iter_symbols():
  if s['st_info']['type']!='STT_FUNC':continue
  sec=e.get_section(s['st_shndx']);start=s['st_value'];size=s['st_size'];body=sec.data()[start:start+size];rels=[]
  for rsec in e.iter_sections():
   if rsec['sh_type']!='SHT_RELA' or rsec['sh_info']!=s['st_shndx']:continue
   sym=e.get_section(rsec['sh_link'])
   for r in rsec.iter_relocations():
    if start<=r['r_offset']<start+size:rels.append({'offset':r['r_offset']-start,'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sym.get_symbol(r['r_info_sym']).name,'symbol_value':sym.get_symbol(r['r_info_sym'])['st_value'],'symbol_section':e.get_section(sym.get_symbol(r['r_info_sym'])['st_shndx']).name if isinstance(sym.get_symbol(r['r_info_sym'])['st_shndx'],int) else sym.get_symbol(r['r_info_sym'])['st_shndx']})
  result.append({'symbol':s.name,'length':size,'sha256':sha(body),'hex':body.hex(),'relocations':rels})
 return result

def main():
 OUT.mkdir(parents=True,exist_ok=True)
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
 hp=ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py'
 spec=importlib.util.spec_from_file_location('h',hp);h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
 im=h.Image(data);_,fds=h.eh_frame_records(data,im.sections);bounds={r['start']:r for r in fds}
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 targets=[];allins={}
 for start,end in [(0x3c3d480,0x3c3f412),(0x3ce5780,0x3ce5a1c),(0x3c36ba0,0x3c374dd)]:
  assert bounds[start]['end']==end,(hex(start),bounds[start])
  b=im.get(start,end-start);ins=list(md.disasm(b,start));assert sum(i.size for i in ins)==len(b)
  edges=[];calls=[];rip=[];valid={i.address for i in ins};allins.update({i.address:i for i in ins})
  for i in ins:
   if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
    dst=i.operands[0].imm
    if start<=dst<end:assert dst in valid
    edges.append([hex(i.address),hex(dst)])
   if i.mnemonic=='call':calls.append([hex(i.address),i.bytes.hex(),i.op_str])
   for op in i.operands:
    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:rip.append([hex(i.address),hex(i.address+i.size+op.mem.disp)])
  targets.append({'start':hex(start),'end':hex(end),'sha256':sha(b),'fde':bounds[start],'instructions':len(ins),'branches':edges,'calls':calls,'rip_references':rip})
 def check_anchors(read):
  for a,b in PINS.items():assert read(a,len(bytes.fromhex(b))).hex()==b,hex(a)
 check_anchors(im.get)
 for a in PINS:assert a in allins
 # Byte-specific corruption controls bypass the image digest to check each anchor.
 controls=0
 for a,b in PINS.items():
  changed=bytearray(im.get(a,len(bytes.fromhex(b))));changed[-1]^=1
  def altered_read(addr,length):
   return bytes(changed) if addr==a else im.get(addr,length)
  try:check_anchors(altered_read)
  except AssertionError:controls+=1
  else:raise AssertionError('anchor mutation accepted')
 # Confirm actual direct edges, not address labels alone.
 for site,dst in [(0x3c3df4e,0x3ce5780),(0x3c3e2b9,0x4562050),(0x3c3e5d7,0x4562190),(0x3c3e77b,0x3c36ba0)]:
  i=allins[site];assert i.mnemonic=='call' and i.operands[0].imm==dst
 raw='\n'.join(f'{a:x}\t{allins[a].bytes.hex()}\t{allins[a].mnemonic} {allins[a].op_str}' for a in sorted(PINS))+'\n'
 (OUT/'original.tsv').write_text(raw, encoding="utf-8")
 version=run(['rustc','--version']).strip();assert '1.95.0' in version
 opts=['--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=2']
 inputs=[SRC/'lib.rs',SRC/'retirement_transition.rs',SRC/'representation_unregister.rs',HERE/'checks.rs',HERE/'probe.rs',hp]
 def prepare(dest,source=None):
  dest.mkdir(exist_ok=True)
  for p in inputs[:3]:shutil.copyfile(p,dest/('logical.rs' if p.name=='lib.rs' else p.name))
  for p in inputs[3:5]:shutil.copyfile(p,dest/p.name)
  if source is not None:(dest/'representation_unregister.rs').write_text(source, encoding="utf-8")
 builds=[]
 for n in [1,2]:
  dest=OUT/f'build{n}';prepare(dest)
  run(['rustc','--crate-name','unregister_composition','--crate-type=rlib','probe.rs',*opts,'-o','probe.rlib'],dest)
  run(['ar','x','probe.rlib'],dest)
  functions=[m for obj in dest.glob('*.o') for m in code(obj)]
  methods=[m for m in functions if 'recovery' in m['symbol'] and '10unregister' in m['symbol']];assert len(methods)==1,len(methods)
  wrapper=next(m for m in functions if m['symbol']=='remove_aux')
  edges=[r for r in wrapper['relocations'] if '6remove' in r['symbol']];assert len(edges)==1,edges
  aux=next(m for m in functions if m['symbol']==edges[0]['symbol'])
  assert any(r['symbol']==aux['symbol'] for r in methods[0]['relocations']), 'composed caller must reference same auxiliary specialization'
  original=im.get(0x3ce5780,0x29c);candidate=bytes.fromhex(aux['hex'])
  comparison={'mode':'extent-mismatch' if len(original)!=len(candidate) else 'complete-body',
              'target_length':len(original),'source_length':len(candidate),'raw_equal':original==candidate,
              'masks':[], 'relocation_binding':'wrapper edge names this same-build function; native helper internals not bound'}
  if len(original)==len(candidate):comparison['raw_differing_offsets']=[i for i,(a,b) in enumerate(zip(original,candidate)) if a!=b]
  builds.append({'unregister':methods[0],'auxiliary_remove':aux,'wrapper':wrapper,'auxiliary_comparison':comparison})
  run(['rustc','--test','checks.rs',*opts,'-o','checks'],dest)
  print(run([str(dest/'checks'),'--nocapture']))
 assert builds[0]==builds[1]
 source=(SRC/'representation_unregister.rs').read_text(encoding="utf-8")
 mutations={
 'inclusive_demotion':('rows.len() < 32','rows.len() <= 32'),
 'suppress_miss_demotion':('if rows.len() < 32','if result.is_some() && rows.len() < 32'),
 'wrong_block_word':('v.words[4]','v.words[3]'),
 'omit_timestamps':('self.timestamps.remove(&owner);',''),
 'wrong_retirement_key':('record_retirement(&owner, &signer)','record_retirement(&signer, &owner)'),
 'gate_write':('if self.blocking.get','self.auxiliary.remove(&owner);\n        if self.blocking.get'),
 }
 outcomes={}
 for name,(old,new) in mutations.items():
  assert source.count(old)==1,(name,source.count(old));dest=OUT/name;prepare(dest,source.replace(old,new))
  run(['rustc','--test','checks.rs',*opts,'-o','checks'],dest)
  p=subprocess.run([str(dest/'checks')],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  (dest/'output.log').write_text(p.stdout, encoding="utf-8");assert p.returncode==101,(name,p.returncode);outcomes[name]=p.returncode
 result={'target_sha256':PIN,'tools':{'rustc':version,'capstone':capstone.__version__},'flags':opts,
 'inputs':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},'target':targets,'source':builds[0],
 'comparison':{'two_compiler_builds_identical':True,'native_identity':False,'reason':'source is unregister arm; enclosing native FDE also contains registration/update; no comparable complete-function scope or aligned denominator','masks':[],'helper_identity':'not established; owned payload/layout differs'},
 'static_anchor_controls':controls,'compiled_mutations':outcomes}
 (OUT/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 print(json.dumps({'source_bytes':builds[0]['unregister']['length'],'static_controls':controls,'compiled_mutations':outcomes}))
 # Ordinary replay must agree with the recorded evidence when present.
 for name in ['results.json','original.tsv']:
  if (HERE/name).exists():assert (HERE/name).read_bytes()==(OUT/name).read_bytes(),name
if __name__=='__main__':main()
