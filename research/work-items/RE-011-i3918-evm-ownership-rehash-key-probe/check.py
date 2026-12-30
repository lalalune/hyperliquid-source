#!/usr/bin/env python3
"""MIT. Static expression lifting and arithmetic checks; no target execution."""
import hashlib,json,sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_MEM,X86_OP_REG,X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
b=TARGET.read_bytes(); assert hashlib.sha256(b).hexdigest()==SHA
with TARGET.open('rb') as f:
 e=ELFFile(f)
 sections=[(s['sh_addr'],s['sh_offset'],s['sh_size'],s['sh_type']) for s in e.iter_sections()]
 rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
assert rel[0x64dfa78]==0x64ffe90 and rel[0x64e7028]==0x3ee1680
assert any(a<=0x64ffe90<a+n and t=='SHT_NOBITS' for a,o,n,t in sections)
def read(a,n):
 p=[o+a-v for v,o,s,t in sections if t!='SHT_NOBITS' and v<=a and a+n<=v+s]
 assert len(p)==1
 return b[p[0]:p[0]+n]
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
def decode(a,z):
 ins=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in ins)==z-a
 return ins
_,fdes,_=fde_extents(b)
records=[];by={}
for a,z in [(0x3ed6d80,0x3ed6edc),(0x3ee1680,0x3ee1cb6)]:
 rows=[r for r in fdes if r['start']==a];assert len(rows)==1 and rows[0]['end']==z
 ins=decode(a,z);boundaries={i.address for i in ins};by.update({i.address:i for i in ins})
 edges=[]
 for i in ins:
  if i.group(cs.CS_GRP_JUMP):
   dest=i.operands[0].imm;assert dest in boundaries
   edges.append([hex(i.address),hex(dest)])
 records.append({'fde':rows[0],'sha256':hashlib.sha256(read(a,z-a)).hexdigest(),'branches':edges})
facts={
0x3ed6eb4:'lea rax, [rsi + 0x20]',0x3ed6ec6:'mov rdx, rax',
0x3ee169b:'mov r12, rdx',0x3ee1723:'mov r9, qword ptr [r12]',
0x3ee196e:'mov rcx, qword ptr [r12]',
0x3ee1777:'neg rax',0x3ee177a:'imul r15, rax, 0x68',
0x3ee1b87:'mov rax, rdi',0x3ee1b8a:'neg rax',0x3ee1b8d:'imul r10, rax, 0x68',
0x3ee1b0d:'jmp 0x3ee1990',
0x3ed6dbd:'shr rdi, 0x39',0x3ee17e6:'shr rdx, 0x39',
0x3ee1a1c:'shr rdx, 0x39',0x3ee1b50:'shr rdx, 0x39',
0x3ee1863:'mov r11d, 0x10',0x3ee1869:'add rax, r11',
0x3ee186c:'and rax, rsi',0x3ee187a:'add r11, 0x10',
0x3ee1b12:'mov r12d, 0x10',0x3ee1b1b:'add r13, r12',
0x3ee1b1e:'and r13, rax',0x3ee1b2b:'add r12, 0x10',
0x3ed6e5e:'add r8, rdi',0x3ed6e61:'add r8, 0x10',0x3ed6e65:'add rdi, 0x10',
0x3ee19f1:'sub r13, r11',0x3ee19f7:'sub rbp, r11',
0x3ee19fa:'xor rbp, r13',0x3ee19fd:'and rbp, rax',
0x3ee1a00:'cmp rbp, 0x10',0x3ee1a04:'jb 0x3ee1b50',
0x3ed6e3f:'je 0x3ed6e6e',0x3ed6e50:'pcmpeqb xmm2, xmm1',
0x3ed6e5c:'jne 0x3ed6e82',0x3ee17d8:'jns 0x3ee1889',0x3ee19e8:'jns 0x3ee1b39',
0x3ee17ea:'lea r11, [r15 - 0x10]',0x3ee17ee:'and r11, rsi',
0x3ee17f5:'mov byte ptr [r8 + r11 + 0x10], dl',
0x3ee1a20:'lea r13, [r12 - 0x10]',0x3ee1a25:'and r13, rax',
0x3ee1a2f:'mov byte ptr [r15 + r13 + 0x10], dl',
0x3ee1b54:'lea r9, [rdi - 0x10]',0x3ee1b58:'and rax, r9',
0x3ee1b62:'mov byte ptr [r15 + rax + 0x10], dl'}
for a,t in facts.items():assert by[a].mnemonic+' '+by[a].op_str==t,(hex(a),t)
# Follow the caller's actual RIP-relative call, not only the relocation value.
i=by[0x3ed6ece];o=i.operands[0]
assert i.mnemonic=='call' and o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
assert i.address+i.size+o.mem.disp==0x64e7028
# Seed stays live across every decoded instruction in the re-seat loops.
for a,z,seed in [(0x3ee1727,0x3ee1861,'r9'),(0x3ee1990,0x3ee1bf4,'rcx')]:
 for i in decode(a,z):
  assert i.mnemonic!='call'
  assert seed not in [i.reg_name(r) for r in i.regs_access()[1]],(hex(i.address),seed)
def op(name,x,y):return (name,*sorted([x,y],key=repr))
def fold(x,y):
 p=op('mul128',x,y);return op('xor',('lo64',p),('hi64',p))
expected=fold(op('xor',fold(op('xor','k1','global'),op('xor','k0','seed')),'k2'),op('xor','k3','global'))
slices=[('lookup',0x3ed6d88,0x3ed6dba),('growth',0x3ee177e,0x3ee17ae),('compaction',0x3ee1990,0x3ee19b9)]
def lift(kind,a,z,mutant=None):
 key,table,ctrl=0x10000,0x20000,0x30000
 regs={'rdx':key,'rsi':table,'rdi':0x40000} if kind=='lookup' else (
 {'rdi':ctrl,'r15':-104*3,'r9':'seed'} if kind=='growth' else
 {'r15':ctrl,'r10':-104*3,'r8':0x64ffe90,'rcx':'seed'})
 base=key if kind=='lookup' else ctrl-104*4
 mem={base+8*j:f'k{j}' for j in range(4)}
 mem.update({table+32:'seed',0x64dfa78:0x64ffe90,0x64ffe90:'global'})
 reads=[]
 def value(i,o):
  if o.type==X86_OP_REG:return regs[i.reg_name(o.reg)]
  assert o.type==X86_OP_MEM and o.size==8
  m=o.mem
  addr=(i.address+i.size if m.base==X86_REG_RIP else regs.get(i.reg_name(m.base),0))+regs.get(i.reg_name(m.index),0)*m.scale+m.disp
  v=mem[addr];reads.append([hex(i.address),v])
  if mutant==i.address and isinstance(v,str):v='wrong_'+v
  return v
 for i in decode(a,z):
  assert i.mnemonic in ('mov','xor','mul'),i.mnemonic
  if i.mnemonic=='mul':
   p=op('mul128',regs['rax'],value(i,i.operands[0]))
   regs['rax']=('lo64',p);regs['rdx']=('lo64' if mutant==i.address else 'hi64',p)
  else:
   d,s=i.operands;assert d.type==X86_OP_REG and d.size==8
   v=value(i,s);name=i.reg_name(d.reg)
   regs[name]=v if i.mnemonic=='mov' else op('xor',regs[name],v)
 expr=repr(regs['rdx'])
 if mutant=='seed':expr=expr.replace("'seed'","'other_seed'")
 return expr,reads
lifted=[];controls=[]
for kind,a,z in slices:
 expr,reads=lift(kind,a,z);assert expr==repr(expected)
 assert sorted(v for _,v in reads if isinstance(v,str) and v.startswith('k'))==['k0','k1','k2','k3']
 mutants=[int(va,16) for va,v in reads if isinstance(v,str)]+[i.address for i in decode(a,z) if i.mnemonic=='mul']+['seed']
 for m in mutants:
  assert lift(kind,a,z,m)[0]!=repr(expected)
  controls.append([kind,hex(m) if isinstance(m,int) else m])
 lifted.append({'kind':kind,'range':[hex(a),hex(z)],'reads':reads,'expression':expr})
probe=[];same_count=0
for B in [4,8,16,32,64,128,256,512,1024,4096]:
 mask=B-1;n=max(1,B//16)
 for start in range(B):
  p=start;step=0;positions=[]
  for j in range(n):
   assert p==((start+16*j*(j+1)//2)&mask)
   positions.append(p);step+=16;p=(p+step)&mask
  assert len(set(positions))==n
  assert len({(p+k)&mask for p in positions for k in range(min(B,16))})==B
  for i in (0,start,mask):
   mirror=((i-16)&mask)+16
   assert mirror==(max(B,16)+i if i<min(B,16) else i)
 vals=range(B) if B<=128 else [0,1,15,16,17,B//2,B-17,B-16,B-1]
 for start in vals:
  for old in vals:
   for new in vals:
    assert ((((old-start)^(new-start))&mask)<16)==(((old-start)&mask)//16==((new-start)&mask)//16)
    same_count+=1
 probe.append({'buckets':B,'all_start_positions':B,'groups_per_start':n})
wrong_group=next((p,i,j) for p in range(32) for i in range(32) for j in range(32)
 if (((((i-p)^(j-p))&31)<16) != ((i//16)==(j//16))))
wrong_mirror=next((B,i) for B in (4,8,16,32) for i in range(B) if (((i-16)&(B-1))+16)!=((i+16)&(B-1)))
out={'target_sha256':SHA,'capstone':cs.__version__,'bodies':records,'lifts':lifted,
 'facts':[[hex(a),by[a].bytes.hex(),t] for a,t in facts.items()],
 'semantic_corruptions_rejected':controls,'probe_boundaries':probe,'same_group_cases':same_count,
 'wrong_group_witness':wrong_group,'wrong_mirror_witness':wrong_mirror,
 'relocations':{'0x64dfa78':'0x64ffe90 (NOBITS)','0x64e7028':'0x3ee1680'}}
encoded=json.dumps(out,indent=2,sort_keys=True)+'\n'
selected=slices+[('lookup-candidate-before-empty',0x3ed6e33,0x3ed6e6e),('same-group',0x3ee19ee,0x3ee1a0a),('growth-probe',0x3ee1863,0x3ee189c),('inplace-probe',0x3ee1b12,0x3ee1b4c)]
raw='\n'.join(f'{i.address:08x} {i.bytes.hex():30s} {i.mnemonic} {i.op_str}'.rstrip() for _,a,z in selected for i in decode(a,z))+'\n'
if '--record' in sys.argv:
 (HERE/'observations.json').write_text(encoded, encoding="utf-8");(HERE/'selected-disassembly.txt').write_text(raw, encoding="utf-8")
else:
 assert (HERE/'observations.json').read_text(encoding="utf-8")==encoded
 assert (HERE/'selected-disassembly.txt').read_text(encoding="utf-8")==raw
print(f'PASS: 3 symbolic key/seed identities; {len(controls)} semantic corruption controls; {sum(x["all_start_positions"] for x in probe)} probe starts; {same_count} same-group cases; 2 arithmetic counterexamples')
