#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Complete static CFG comparison; executes only independently built Rust tests."""
import hashlib, io, json, pathlib, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA=0x3d9a120
FLAGS=['--crate-type=lib','--edition=2021','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','-C','panic=unwind','-C','target-cpu=x86-64','-C','target-feature=-avx']
LAYOUT=['-C','llvm-args=-vectorize-slp=false -enable-ext-tsp-block-placement']
sha=lambda b:hashlib.sha256(b).hexdigest()
def decode(b):
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 ins=list(md.disasm(b,0));assert sum(i.size for i in ins)==len(b)
 return {i.address:i for i in ins}
def graph_equal(a,b):
 """Bijection of every reachable non-padding/non-unconditional-jump instruction.
 Only NOP and direct JMP may be bypassed. All other non-branch bytes must equal;
 conditional mnemonic and both ordered edges must equal. No instruction executes.
 """
 da,db=decode(a),decode(b)
 assert len(a)==len(b)==249
 for d in [da,db]:
  assert [(i.address,bytes(i.bytes).hex()) for i in d.values() if i.mnemonic=='nop']==[(0x6d,'0f1f00')]
  assert sum(i.mnemonic=='jmp' for i in d.values())==1
  for i in d.values():
   assert not i.mnemonic.startswith('call') and 'rip' not in i.op_str
   if i.mnemonic.startswith('j'): assert i.operands[0].type==2 and i.operands[0].imm in d
 seen_a=set();seen_b=set();mapping={};reverse={};pending=[(0,0)]
 def skip(d,addr,seen):
  local=set()
  while d[addr].mnemonic in ['nop','jmp']:
   assert addr not in local;local.add(addr);seen.add(addr)
   i=d[addr];addr=i.operands[0].imm if i.mnemonic=='jmp' else addr+i.size
  return addr
 while pending:
  x,y=pending.pop();x=skip(da,x,seen_a);y=skip(db,y,seen_b)
  if x in mapping:assert mapping[x]==y;continue
  assert y not in reverse;mapping[x]=y;reverse[y]=x;seen_a.add(x);seen_b.add(y)
  i,j=da[x],db[y];assert i.mnemonic==j.mnemonic
  if i.mnemonic.startswith('j'):
   assert i.size==j.size
   pending.extend([(i.operands[0].imm,j.operands[0].imm),(x+i.size,y+j.size)])
  else:
   assert bytes(i.bytes)==bytes(j.bytes)
   if i.mnemonic!='ret':pending.append((x+i.size,y+j.size))
 # Unreachable alignment is recorded and verified byte-for-byte, not execution.
 for d,seen in [(da,seen_a),(db,seen_b)]:assert set(d)-seen=={0x6d}
 return {'instruction_bijection':[[x,y] for x,y in sorted(mapping.items())], 'padding_offsets':[0x6d], 'transparent_jump_count_each':1}
def object_body(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));s=e.get_section_by_name('.text.compact');assert s
 syms=[s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='compact'];assert len(syms)==1
 assert syms[0]['st_value']==0 and syms[0]['st_size']==s['sh_size']
 rel=e.get_section_by_name('.rela.text.compact');assert rel is None or rel.num_relocations()==0
 fs=[f for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)]
 assert any(f['initial_location']==0 and f['address_range']==s['sh_size'] for f in fs)
 return s.data()
def derive():
 raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==DIGEST
 elf=ELFFile(io.BytesIO(raw))
 def read(va,n):
  for s in elf.iter_sections():
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
    off=s['sh_offset']+va-s['sh_addr'];return raw[off:off+n]
  raise AssertionError(hex(va))
 fs={f['initial_location']:f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 assert fs[VA]['address_range']==249 and fs[0x3cc5bd0]['address_range']==294
 target=read(VA,249)
 md=Cs(CS_ARCH_X86,CS_MODE_64)
 calls=[{'va':hex(i.address),'hex':i.bytes.hex(),'destination':i.op_str} for i in md.disasm(read(0x3cc5bd0,294),0x3cc5bd0) if i.mnemonic=='call' and i.op_str==hex(VA)]
 assert len(calls)==1
 result={'artifact_sha256':DIGEST,'target':{'start':hex(VA),'end':hex(VA+249),'file_offset':hex(VA-0x1000),'hex':target.hex(),'sha256':sha(target),'fde_offset':fs[VA].offset},'caller':{'start':'0x3cc5bd0','end':'0x3cc5cf6','edges':calls},'flags':FLAGS,'layout_flags':LAYOUT,'builds':{}}
 with tempfile.TemporaryDirectory(prefix='tier-compaction-') as temp:
  tmp=pathlib.Path(temp)
  for name,extra in [('default',[]),('no_slp',['-C','llvm-args=-vectorize-slp=false']),('layout',LAYOUT)]:
   bodies=[]
   for n in range(2):
    out=tmp/f'{name}-{n}.o'
    subprocess.run(['rustc','+1.95.0',*FLAGS,*extra,str(P/'candidate.rs'),'-o',str(out)],check=True)
    bodies.append(object_body(out))
   assert bodies[0]==bodies[1];b=bodies[0]
   result['builds'][name]={'length':len(b),'hex':b.hex(),'sha256':sha(b),'raw_equal_bytes':sum(x==y for x,y in zip(target,b)) if len(b)==249 else None,'full_raw_equal':target==b,'relocations':[],'two_builds_equal':True}
   if name=='layout':candidate=b
  assert result['builds']['default']['length']==221
  assert result['builds']['no_slp']['length']==249
  assert result['builds']['layout']['raw_equal_bytes']==238
  result['cfg']=graph_equal(target,candidate)
  # Comparator controls mutate each instruction opcode separately, excluding NOP.
  rejected=0
  for i in decode(target).values():
   if i.mnemonic=='nop':continue
   bad=bytearray(target);bad[i.address]^=0x80
   try:graph_equal(bytes(bad),candidate)
   except (AssertionError,KeyError,IndexError):rejected+=1
   else:raise AssertionError(('undetected instruction damage',i.address))
  for bad in [target[:-1],target+b'\x90']:
   try:graph_equal(bad,candidate)
   except AssertionError:rejected+=1
   else:raise AssertionError('extent damage accepted')
  result['cfg_controls_rejected']=rejected
  # Reconstructed tests use the same optimization recipe as the compared body.
  testflags=['--edition=2021','--test','-C','opt-level=3','-C','overflow-checks=yes',*LAYOUT]
  subprocess.run(['rustc','+1.95.0',*testflags,str(P/'tests.rs'),'-o',str(tmp/'tests')],check=True)
  subprocess.run([str(tmp/'tests')],check=True)
  originals=(P/'candidate.rs').read_text(encoding="utf-8")
  mutants={'keep_first':originals.replace('std::mem::swap(&mut later.payload, &mut earlier.payload);',''), 'wrong_equality':originals.replace('later.bound == earlier.bound','later.bound != earlier.bound'), 'partial_payload':originals.replace('&mut later.payload, &mut earlier.payload','&mut later.payload[0], &mut earlier.payload[0]')}
  (tmp/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
  for name,source in mutants.items():
   assert source!=originals;(tmp/'candidate.rs').write_text(source, encoding="utf-8")
   subprocess.run(['rustc','+1.95.0',*testflags,str(tmp/'tests.rs'),'-o',str(tmp/'mutant')],check=True)
   p=subprocess.run([str(tmp/'mutant')],capture_output=True,text=True)
   assert p.returncode!=0 and 'FAILED' in p.stdout
  result['semantic_mutants_rejected']=list(mutants)
 result['tools']={'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)}
 return result
if __name__=='__main__':
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split(None,1);assert sha((P/name).read_bytes())==digest,name
 result=derive();assert result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'observation drift'
 print('PASS: 238/249 raw bytes; complete CFG bijection; zero calls/relocations; controls',result['cfg_controls_rejected'])
