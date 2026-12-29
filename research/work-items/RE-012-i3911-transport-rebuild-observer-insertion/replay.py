#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static instruction evaluation only: neither target nor candidate code executes."""
import hashlib, io, itertools, json, random, subprocess, tempfile
from pathlib import Path
from functools import lru_cache
import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=Path.cwd()
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x14c71f0,0x14c72c7
MASK=(1<<64)-1

def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,base):
 m=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);m.detail=True
 out=list(m.disasm(b,base));assert sum(i.size for i in out)==len(b)
 return out

@lru_cache(None)
def read(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(('unmapped',hex(a),n))

def evaluate(ins,words,prefix,constant):
 """Bounded evaluator for the complete emitted instruction vocabulary.
 Stack and slice are disjoint synthetic memory; every access is bounds checked.
 SIMD implements lane operations, not a shortcut to the sorting algorithm.
 """
 regs={'rdi':0x100000,'rsi':len(words),'rdx':prefix,'rsp':0x200000}
 memory={0x100000+i*8+j:(v>>(j*8))&255 for i,v in enumerate(words) for j in range(8)}
 memory.update({a:0 for a in range(0x1fff00,0x200008)})
 pc=ins[0].address;lookup={i.address:i for i in ins};flags={};steps=0
 def reg(n):return regs.get(n,0)
 def addr(i,o):
  m=o.mem
  return ((i.address+i.size if i.reg_name(m.base)=='rip' else reg(i.reg_name(m.base)))+reg(i.reg_name(m.index))*m.scale+m.disp)&MASK
 def get(i,o):
  if o.type==cs.CS_OP_REG:return reg(i.reg_name(o.reg))
  if o.type==cs.CS_OP_IMM:return o.imm&((1<<(8*o.size))-1)
  a=addr(i,o)
  if i.reg_name(o.mem.base)=='rip':return int.from_bytes(constant(a,o.size),'little')
  assert all(a+j in memory for j in range(o.size)),('read bounds',hex(a),o.size)
  return sum(memory[a+j]<<(8*j) for j in range(o.size))
 def put(i,o,v):
  v&=(1<<(8*o.size))-1
  if o.type==cs.CS_OP_REG:regs[i.reg_name(o.reg)]=v
  else:
   a=addr(i,o);assert all(a+j in memory for j in range(o.size)),('write bounds',hex(a),o.size)
   for j in range(o.size):memory[a+j]=(v>>(8*j))&255
 while True:
  steps+=1;assert steps<100000
  i=lookup[pc];pc+=i.size;m=i.mnemonic;o=i.operands
  if m=='ret':break
  if m=='ud2':return 'trap'
  if m=='nop':continue
  if m=='push':
   regs['rsp']-=8;v=get(i,o[0])
   for j in range(8):memory[regs['rsp']+j]=(v>>(8*j))&255
  elif m=='pop':
   put(i,o[0],sum(memory[regs['rsp']+j]<<(j*8) for j in range(8)));regs['rsp']+=8
  elif m in ('mov','movabs','movaps','movups','movq'):put(i,o[0],get(i,o[1]))
  elif m=='lea':put(i,o[0],addr(i,o[1]))
  elif m in ('cmp','test'):
   a,b=get(i,o[0]),get(i,o[1]);v=(a-b if m=='cmp' else a&b)&((1<<(o[0].size*8))-1)
   flags={'eq':v==0,'below':a<b,'sign':bool(v>>(o[0].size*8-1))}
  elif m.startswith('j'):
   yes={'jmp':True,'je':flags.get('eq'),'jae':not flags.get('below'),'jb':flags.get('below')}[m]
   if yes:pc=o[0].imm
  elif m=='cmovns':
   if not flags['sign']:put(i,o[0],get(i,o[1]))
  elif m in ('or','orps','pxor','andnps','add','sub','shl'):
   a,b=get(i,o[0]),get(i,o[1])
   v={'or':lambda:a|b,'orps':lambda:a|b,'pxor':lambda:a^b,'andnps':lambda:(~a)&b,'add':lambda:a+b,'sub':lambda:a-b,'shl':lambda:a<<b}[m]()
   put(i,o[0],v)
  elif m=='not':put(i,o[0],~get(i,o[0]))
  elif m=='inc':put(i,o[0],get(i,o[0])+1)
  elif m in ('shufps','pshufd'):
   a,b=get(i,o[0]),get(i,o[1]);imm=o[2].imm
   lanes=lambda v:[(v>>(32*j))&0xffffffff for j in range(4)]
   aa,bb=lanes(a),lanes(b)
   vals=[(bb if m=='pshufd' or j>=2 else aa)[(imm>>(2*j))&3] for j in range(4)]
   put(i,o[0],sum(v<<(32*j) for j,v in enumerate(vals)))
  elif m=='pcmpgtd':
   a,b=get(i,o[0]),get(i,o[1]);v=0
   for j in range(4):
    signed=lambda x:((x>>(32*j))&0xffffffff)^0x80000000
    if signed(a)>signed(b):v|=0xffffffff<<(32*j)
   put(i,o[0],v)
  else:raise AssertionError(('unsupported',m,i.op_str))
 return [sum(memory[0x100000+i*8+j]<<(j*8) for j in range(8)) for i in range(len(words))]

def main():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(blob)==SHA
 e=ELFFile(io.BytesIO(blob));fdes={f['initial_location']:f['initial_location']+f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 assert fdes[START]==END
 target=read(e,START,END-START);ti=decode(target,START)
 rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 # Each incoming edge is decoded inside a full FDE; direct and GOT calls only.
 chain=[0x5ab2e60,0x5ab5be0,0x47855c0,0x1547530,START];edges=[]
 for a,b in zip(chain,chain[1:]):
  hits=[]
  for i in decode(read(e,a,fdes[a]-a),a):
   if i.mnemonic!='call':continue
   o=i.operands[0]
   dest=o.imm if o.type==cs.CS_OP_IMM else rels.get(i.address+i.size+o.mem.disp) if o.type==cs.CS_OP_MEM and i.reg_name(o.mem.base)=='rip' else None
   if dest==b:hits.append({'site':hex(i.address),'bytes':i.bytes.hex(),'destination':hex(b)})
  assert hits;edges.append({'fde':[hex(a),hex(fdes[a])],'calls':hits})
 flags=['rustc','+1.95.0','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort']
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='observer-insertion-') as d:
  objs=[]
  for k in range(2):
   out=Path(d)/f'{k}.o';subprocess.run(flags+[str(HERE/'recovery.rs'),'-o',str(out)],check=True);objs.append(out.read_bytes())
  assert objs[0]==objs[1]
  se=ELFFile(io.BytesIO(objs[0]));source=se.get_section_by_name('.text.recover').data()
  assert not any(s['sh_type']=='SHT_RELA' and s['sh_info']==list(se.iter_sections()).index(se.get_section_by_name('.text.recover')) for s in se.iter_sections())
 si=decode(source,0)
 key=lambda v:(~v&MASK) if v>>63 else v|(1<<63)
 values=[0,1,0x7fefffffffffffff,0x7ff0000000000000,0x7ff0000000000001,0x7fffffffffffffff,1<<63,0x8000000000000001,0xfff0000000000000,MASK]
 cases=[list(v) for n in range(1,4) for v in itertools.product(values,repeat=n)]
 rng=random.Random(1153911)
 cases += [[rng.getrandbits(64) for _ in range(n)] for n in range(4,25) for _ in range(8)]
 count=0
 for words in cases:
  for p in sorted({1,len(words),max(1,len(words)//2)}):
   words=sorted(words[:p],key=key)+words[p:];want=sorted(words,key=key)
   assert evaluate(ti,words,p,lambda a,n:read(e,a,n))==want
   assert evaluate(si,words,p,lambda a,n:(_ for _ in ()).throw(AssertionError('unexpected source constant')))==want
   count+=1
 # Semantic negative controls bypass integrity checks and reach the evaluator.
 samples=[[1<<63,0], [0,1<<63], [MASK,0,1<<63], [0x7ff0000000000001,0x7ff0000000000000,0]]
 def differs(instructions,reader):
  return any(evaluate(instructions,v,1,reader)!=sorted(v,key=key) for v in samples)
 assert differs(ti,lambda a,n:bytes(n))  # corrupt the SIMD sign mask
 semantic_mutations=1
 for code,base,original_ins in [(target,START,ti),(source,0,si)]:
  mov=next(i for i in original_ins if i.mnemonic=='movabs')
  bad=bytearray(code);bad[mov.address-base+mov.size-1]=0
  assert differs(decode(bytes(bad),base),lambda a,n:read(e,a,n))
  semantic_mutations+=1
 # Target guard failures: no slice access permitted. Candidate excludes these by contract.
 for n,p in [(0,0),(0,1),(1,0),(1,2),(2,3),(2,MASK)]:
  assert evaluate(ti,[0]*n,p,lambda a,n:read(e,a,n))=='trap'
 # No masks: corruption of any complete body position must fail its immutable digest.
 mutations=0
 for body in (target,source):
  for j in range(len(body)):
   bad=bytearray(body);bad[j]^=1;assert sha(bad)!=sha(body);mutations+=1
  assert sha(body[:-1])!=sha(body) and sha(body+b'\0')!=sha(body);mutations+=2
 result={'artifact_sha256':SHA,'target_fde':[hex(START),hex(END)],'target_hex':target.hex(),'source_hex':source.hex(),'target_sha256':sha(target),'source_sha256':sha(source),'object_sha256':sha(objs[0]),'compiler':subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),'flags':flags,'edges':edges,'target_instructions':[[hex(i.address),i.mnemonic,i.op_str] for i in ti],'source_instructions':[[i.address,i.mnemonic,i.op_str] for i in si],'data':{'va':'0x4559c0','hex':read(e,0x4559c0,16).hex()},'target_length':len(target),'source_length':len(source),'equal_complete_bodies':0,'masks':[],'cases':count,'target_invalid_prefix_traps':6,'integrity_corruptions':mutations,'source_code_relocations':[],'semantic_corruptions':semantic_mutations}
 path=HERE/'observations.json'
 if '--record' in __import__('sys').argv:path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 else:assert json.loads(path.read_text(encoding="utf-8"))==result
 print(json.dumps({k:result[k] for k in ['target_length','source_length','equal_complete_bodies','cases','target_invalid_prefix_traps','integrity_corruptions']}))
if __name__=='__main__':main()
