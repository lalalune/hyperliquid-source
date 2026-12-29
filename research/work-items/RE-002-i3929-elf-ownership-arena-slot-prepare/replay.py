#!/usr/bin/env python3
"""MIT. Offline abstract interpretation of authenticated bytes; never execute target."""
import hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(raw).hexdigest()==SHA
secs=sections(raw); fs=fde_extents(raw)[1];fdes={f['start']:f for f in fs}
A=0x63a5550;B=0x63a56a5;G=0x6712130;STATE=0x100000000;ALLOC=0x300000000;STACK=0x700000000;CTX=0xabc;PARAM=0xdef;BASE=0x123
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True

def off(a,n=1):
 s=next(s for s in secs if s['name']!='.bss' and s['address']<=a and a+n<=s['address']+s['size']);return s['offset']+a-s['address']
def read(a,n):o=off(a,n);return raw[o:o+n]
def decode(a,b):
 ins=list(md.disasm(read(a,b-a),a));assert sum(i.size for i in ins)==b-a;return ins
body=read(A,B-A);assert fdes[A]['end']==B
ins=decode(A,B);assert len(ins)==97
sites={i.address for i in ins}
assert read(B,11)==b'\xcc'*11
assert all(i.operands[0].imm in sites for i in ins if i.group(capstone.CS_GRP_JUMP))
ALIASES={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp','r8d':'r8','r9d':'r9','r10d':'r10','r11d':'r11','r12d':'r12'}
def get(m,a,n):return int.from_bytes(bytes(m[a+i] for i in range(n)),'little')
def put(m,a,n,v):
 assert all(a+i in m for i in range(n)),('unmapped write',hex(a),n)
 for i,b in enumerate((v% (1<<(8*n))).to_bytes(n,'little')):m[a+i]=b
def region(m,a,n):
 for i in range(n):m[a+i]=0

def evaluate(initial,fail_alloc,fail_construct,patch=None):
 data=bytearray(body)
 if patch:
  a,b=patch;data[a-A:a-A+len(b)]=b
 code={i.address:i for i in md.disasm(bytes(data),A)}
 m=initial.copy();region(m,STACK-64,72)
 reg={'rdi':CTX,'rsi':PARAM,'rsp':STACK,'rbx':11,'rbp':22,'r12':33}
 zf=False;pc=A;path=[];calls=[];trace=[]
 def r(name):return reg[ALIASES.get(name,name)]& (0xffffffff if name in ALIASES else 0xffffffffffffffff)
 def address(op,i):
  x=op.mem;return ((i.address+i.size if x.base==X86_REG_RIP else r(md.reg_name(x.base)) if x.base else 0)+(r(md.reg_name(x.index))*x.scale if x.index else 0)+x.disp)&0xffffffffffffffff
 def val(op,i):
  if op.type==X86_OP_IMM:return op.imm&((1<<(op.size*8))-1)
  if op.type==X86_OP_REG:return r(md.reg_name(op.reg))
  assert op.type==X86_OP_MEM;return get(m,address(op,i),op.size)
 def write(op,i,x):
  if op.type==X86_OP_REG:reg[ALIASES.get(md.reg_name(op.reg),md.reg_name(op.reg))]=x&((1<<(op.size*8))-1)
  else:
   assert op.type==X86_OP_MEM;put(m,address(op,i),op.size,x)
 for _ in range(150):
  i=code[pc];path.append(pc);ops=i.operands;nextpc=pc+i.size;t=i.mnemonic
  if t=='mov':write(ops[0],i,val(ops[1],i))
  elif t=='lea':write(ops[0],i,address(ops[1],i))
  elif t=='xor':
   x=0 if ops[0].type==ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg else val(ops[0],i)^val(ops[1],i)
   write(ops[0],i,x);zf=x==0
  elif t=='cmp':zf=val(ops[0],i)==val(ops[1],i)
  elif t=='test':zf=(val(ops[0],i)&val(ops[1],i))==0
  elif t in ('cmove','cmovne'):
   if zf==(t=='cmove'):write(ops[0],i,val(ops[1],i))
  elif t in ('je','jne','jmp'):
   if t=='jmp' or zf==(t=='je'):nextpc=ops[0].imm
  elif t=='push':reg['rsp']-=8;put(m,reg['rsp'],8,val(ops[0],i))
  elif t=='pop':write(ops[0],i,get(m,reg['rsp'],8));reg['rsp']+=8
  elif t=='nop':pass
  elif t=='call':
   target=ops[0].imm;calls.append(target)
   if target==0x636b0a0:result=BASE;args=[]
   elif target==0x636b370:
    args=[r(x) for x in ('rdi','rsi','rdx','rcx')];assert args==[CTX,BASE,0x93e0,16];result=0 if fail_alloc else ALLOC
   elif target==0x634ebb0:
    args=[r(x) for x in ('rdi','rsi','rdx')];assert args[0]==CTX and args[2]==PARAM;result=0 if fail_construct else 0x987
   else:raise AssertionError(('unknown call',hex(target)))
   trace.append([hex(i.address),hex(target),args,result])
   # Model opaque SysV calls with caller-saved clobbers and declared return only.
   for name in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11'):reg.pop(name,None)
   reg['rax']=result;zf=False
  elif t=='ret':
   assert reg['rsp']==STACK and [reg[x] for x in ('rbx','rbp','r12')]==[11,22,33]
   out={a:m[a] for a in initial};return r('eax'),calls,out,path,trace
  else:raise AssertionError(('unsupported instruction',hex(pc),t))
  pc=nextpc
 raise AssertionError('step budget exceeded')

def slot(i):return 0 if i==4096 else 1 if i==4097 else (i+2)&0xffffffff

def fixture(count,index,ring,present):
 m={};region(m,G,8);put(m,G,8,STATE);region(m,STATE,40);put(m,STATE+8,4,count)
 # Sparse synthetic table supports arithmetic boundary controls, not reachable allocation sizes.
 region(m,STATE+24+8*slot(index),8);put(m,STATE+24+8*slot(index),8,0x400000000 if present else 0)
 region(m,ALLOC,96)
 nodes=[0x200000000+256*j for j in range(2 if ring==-2 else max(1,ring))]
 if ring==0:pass
 elif ring==-2:
  for n in nodes:region(m,n,24)
  put(m,STATE+16,8,nodes[0]);put(m,nodes[0],4,index)
  put(m,nodes[0]+8,8,nodes[1]);put(m,nodes[0]+16,8,nodes[0])
  put(m,nodes[1]+8,8,nodes[0]);put(m,nodes[1]+16,8,nodes[0])
 elif ring==-1:
  region(m,nodes[0],24);put(m,STATE+16,8,nodes[0]);put(m,nodes[0],4,999)
 else:
  for j,n in enumerate(nodes):
   region(m,n,24);put(m,n,4,index if j==(1 if ring>1 else 0) else 999)
   put(m,n+8,8,nodes[(j-1)%ring]);put(m,n+16,8,nodes[(j+1)%ring])
  put(m,STATE+16,8,nodes[0])
 return m

# Connect the helper to two RR04-owned named-tree leaves using actual RELA addends.
rela=next(s for s in secs if s['name']=='.rela.dyn');rel={}
for o in range(rela['offset'],rela['offset']+rela['size'],24):
 a,t,v=struct.unpack_from('<QQq',raw,o)
 if t==8:rel[a]=(v,o)
def q(a):return struct.unpack('<Q',read(a,8))[0]
def reloc(a):
 v,o=rel[a];return dict(slot=hex(a),target=hex(v),file_offset=hex(o),bytes=raw[o:o+24].hex())
def name(a):
 o=off(a);end=raw.index(0,o);assert end-o<100;return raw[o:end].decode('ascii')
caller_sites=(0x63a5757,0x63a59fc)
owners=[next(f for f in fs if f['start']<=a<f['end']) for a in caller_sites]
leaf_bindings=[]
def walk(node,path,chain,depth=0):
 assert depth<12
 assert q(node)==1
 if node+32 in rel and rel[node+32][0] in [f['start'] for f in owners]:
  leaf_bindings.append(dict(path=path,node=hex(node),bytes=read(node,40).hex(),file_offset=hex(off(node)),handler=reloc(node+32),name=reloc(node+8),parent_chain=chain))
 if node+24 in rel:
  child=rel[node+24][0]
  if q(child)==1:
   for k in range(q(node+16)):
    c=child+40*k;walk(c,path+'.'+name(rel[c+8][0]),chain+[reloc(node+24)],depth+1)
walk(0x64da4c0,'root',[])
assert len(leaf_bindings)==2
callers=[]
for (a,b),f,site in zip(((0x63a574f,0x63a5777),(0x63a59f4,0x63a5a1c)),owners,caller_sites):
 decoded=decode(a,b);call=next(i for i in decoded if i.address==site)
 assert call.mnemonic=='call' and call.operands[0].imm==A
 callers.append(dict(start=hex(a),end=hex(b),fde_start=hex(f['start']),fde_end=hex(f['end']),fde_file_offset=hex(f['fde']),file_offset=hex(off(a)),bytes=read(a,b-a).hex(),instructions=[[hex(i.address),i.mnemonic,i.op_str] for i in decoded]))

cases=[];coverage=set();edges=set();records=[];inputs=[];expected=[];samples=[]
for count in (0,1,7,4094,4095,4096,4097,0xfffffffe,0xffffffff):
 for ring in (0,-1,-2,1,2,3,4):
  for index in ([count] if ring in (0,-1) else sorted({0,count,max(0,count-1),4096,4097,0xffffffff})):
   for present in (False,True):
    for fa,fc in ((False,False),(False,True),(True,False)):
     m=fixture(count,index,ring,present)
     result,calls,after,path,trace=evaluate(m,fa,fc)
     assert all(t[2]==[CTX,index,PARAM] for t in trace if t[1]=='0x634ebb0')
     coverage.update(path);edges.update(zip(path,path[1:]))
     cases.append((m,fa,fc));row=[count,index,ring,int(present),int(fa),int(fc),result,get(after,STATE+8,4),get(after,STATE+16,8),get(after,STATE+24+8*slot(index),8)]
     records.append(row)
     if count==7 and ring==2 and index==6:
      samples.append(dict(case=row,call_trace=trace,selected_node_before=[get(m,0x200000100+x,n) for x,n in ((0,4),(8,8),(16,8))],selected_node_after=[get(after,0x200000100+x,n) for x,n in ((0,4),(8,8),(16,8))]))
     inputs.append(' '.join(map(str,[int(fa),int(fc)]+[x for a,b in sorted(m.items()) for x in (a,b)])))
     expected.append([result,len(calls)]+calls+[x for a,b in sorted(after.items()) for x in (a,b)])
# Bad or truncated memory is rejected, never filled implicitly.
for address in (G,STATE+8,STATE+16):
 bad=fixture(1,1,0,False);del bad[address]
 try:evaluate(bad,False,False)
 except (KeyError,AssertionError):pass
 else:raise AssertionError('unmapped memory accepted')
controls=[]
for name,patch in [
 ('count increment changed to two',(0x63a5600,bytes.fromhex('448d6302'))),
 ('count equality inverted',(0x63a55f7,bytes.fromhex('7507'))),
 ('constructor failure inverted',(0x63a55e7,bytes.fromhex('0f85a3000000'))),
 ('ordinary slot offset changed',(0x63a55bd,bytes.fromhex('8d4303'))),
 ('inline pointer offset changed',(0x63a562f,bytes.fromhex('488d5050'))),
 ('list unlink omitted',(0x63a5590,bytes.fromhex('90909090'))),
]:
 mismatches=0;rejections=0
 for (m,fa,fc),want in zip(cases,expected):
  try:
   result,calls,after,_,_=evaluate(m,fa,fc,patch)
   got=[result,len(calls)]+calls+[x for a,b in sorted(after.items()) for x in (a,b)]
   mismatches+=got!=want
  except (KeyError,AssertionError):rejections+=1
 assert mismatches+rejections>0;controls.append([name,mismatches,rejections])
# Independent model built twice into temporary ignored storage; binaries are our own Rust.
work=ROOT/'work/worker46-slot';work.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(dir=work) as td:
 outputs=[];binary_hashes=[]
 for k in (1,2):
  binary=Path(td)/f'model{k}'
  subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'model.rs'),'-o',str(binary)],check=True)
  binary_hashes.append(hashlib.sha256(binary.read_bytes()).hexdigest())
  out=subprocess.run([str(binary)],input='\n'.join(inputs)+'\n',text=True,capture_output=True,check=True).stdout
  got=[list(map(int,line.split())) for line in out.splitlines()]
  for j,(x,y) in enumerate(zip(got,expected)):
   assert x==y,('Rust mismatch',j,records[j],x[:8],y[:8])
  assert len(got)==len(expected);outputs.append(hashlib.sha256(out.encode()).hexdigest())
 assert outputs[0]==outputs[1]
# Keep body and CFG evidence compact. Full instruction bytes are 341 bytes, no normalization.
conditional={i.address for i in ins if i.mnemonic in ('je','jne')}
missing_edges=[]
for i in ins:
 if i.address in conditional:
  for target in (i.address+i.size,i.operands[0].imm):
   if (i.address,target) not in edges:missing_edges.append([hex(i.address),hex(target)])
assert not missing_edges
assert all(i.mnemonic=='nop' for i in ins if i.address not in coverage)
assert sum(i.mnemonic=='ret' for i in ins)==3
versions=dict(python=sys.version.split()[0],capstone=capstone.__version__,rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),objdump=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0])
parsers={p:hashlib.sha256((ROOT/'tools'/p).read_bytes()).hexdigest() for p in ('elf_index.py','fde_extents.py')}
evidence=dict(tool_versions=versions,parser_sha256=parsers,sample_transitions=samples,leaf_bindings=leaf_bindings,caller_slices=callers,target_sha256=SHA,start=hex(A),end=hex(B),file_offset=hex(off(A)),fde_file_offset=hex(fdes[A]['fde']),bytes=body.hex(),body_sha256=hashlib.sha256(body).hexdigest(),instructions=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins],calls=[[hex(i.address),hex(i.operands[0].imm)] for i in ins if i.mnemonic=='call'],branches=[[hex(i.address),i.mnemonic,hex(i.operands[0].imm)] for i in ins if i.group(capstone.CS_GRP_JUMP)],case_count=len(cases),instruction_coverage=len(coverage),unvisited_instructions=[[hex(i.address),i.mnemonic] for i in ins if i.address not in coverage],uncovered_conditional_edges=missing_edges,controls=controls,malformed_memory_controls=3,model_result_sha256=outputs[0])
if '--record' in sys.argv:
 (HERE/'observations.json').write_text(json.dumps(evidence,indent=2)+'\n', encoding="utf-8")
 (HERE/'cases.tsv').write_text('\n'.join('\t'.join(map(str,row)) for row in records)+'\n', encoding="utf-8")
else:
 assert evidence==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
 assert records==[list(map(int,row.split())) for row in (HERE/'cases.tsv').read_text(encoding="utf-8").splitlines()]
print(json.dumps({k:evidence[k] for k in ('target_sha256','body_sha256','case_count','instruction_coverage','unvisited_instructions','uncovered_conditional_edges','controls','malformed_memory_controls','model_result_sha256')},indent=2))
print('PASS: full 341-byte body decoded; synthetic-state static evaluation = independently authored Rust model; two build outputs agree')
print('Rust executable hashes (not target byte comparison):',*binary_hashes)
