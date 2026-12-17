# MIT. Bounded static transfer checker, never executes target or candidate code.
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
MASK=(1<<64)-1
START=0x3ced370
HELPER=0x3f10fb0
GOT=0x7001000 # symbolic cell, not an asserted target address

def analyze(code, flag, base, incoming, helper_return, relocations=()):
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 ins=list(md.disasm(code,START));by={i.address:i for i in ins}
 assert sum(i.size for i in ins)==len(code)
 rels={START+r['offset']:r for r in relocations}
 regs={r:0x900000+k*0x100 for k,r in enumerate(['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15'])}
 regs.update(rdi=incoming,rsp=0x800008);saved={r:regs[r] for r in ['rbx','rbp','r12','r13','r14','r15','rsp']}
 mem={};trace=[];seen=set();eq=None
 slot=base-0x498
 def addr(op,i):
  m=op.mem
  v=m.disp
  if m.base:v+=i.address+i.size if i.reg_name(m.base)=='rip' else regs[i.reg_name(m.base)]
  if m.index:v+=regs[i.reg_name(m.index)]*m.scale
  if m.segment:
   assert i.reg_name(m.segment)=='fs';v+=base
  return v&MASK
 def get(op,i):
  if op.type==X86_OP_REG:return regs[i.reg_name(op.reg)]
  if op.type==X86_OP_IMM:return op.imm&MASK
  assert op.type==X86_OP_MEM
  related=[r for off,r in rels.items() if i.address<=off<i.address+i.size]
  if related:
   assert len(related)==1
   r=related[0];assert (r['symbol'],r['type'],r['addend'])==('QUEUED_TLS',22,-4)
   return (-0x498)&MASK
  a=addr(op,i)
  if a==base and op.size==8:return base # FS:0 thread-pointer self reference
  if a==slot+12 and op.size==1:return flag
  assert (a,op.size) in mem,('unsupported read',hex(a),op.size)
  return mem[a,op.size]
 def put(op,i,v):
  if op.type==X86_OP_REG:regs[i.reg_name(op.reg)]=v&MASK
  else:
   assert op.type==X86_OP_MEM;mem[addr(op,i),op.size]=v&MASK
 pc=START
 for _ in range(80):
  i=by[pc];seen.add(pc);ops=i.operands;nxt=pc+i.size;m=i.mnemonic
  if m=='mov':put(ops[0],i,get(ops[1],i))
  elif m=='lea':put(ops[0],i,addr(ops[1],i))
  elif m=='add':put(ops[0],i,get(ops[0],i)+get(ops[1],i))
  elif m=='cmp':eq=get(ops[0],i)==get(ops[1],i)
  elif m in ('je','jne'):
   assert eq is not None
   if eq==(m=='je'):nxt=ops[0].imm
  elif m=='push':
   v=get(ops[0],i);regs['rsp']-=8;mem[regs['rsp'],8]=v
  elif m=='pop':
   put(ops[0],i,mem[regs['rsp'],8]);regs['rsp']+=8
  elif m=='call':
   rs=[r for off,r in rels.items() if pc<=off<nxt]
   if rs:
    assert len(rs)==1 and (rs[0]['symbol'],rs[0]['type'],rs[0]['addend'])==('initialize',4,-4)
    dest=HELPER
   else:dest=get(ops[0],i)
   assert dest==HELPER,('helper',dest)
   trace.append((dest,regs['rdi'],regs['rsi']))
   assert regs['rsp']%16==0
   for k,r in enumerate(['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']):regs[r]=0xa00000+k*0x100
   regs['rax']=helper_return
  elif m=='ret':
   assert all(regs[r]==v for r,v in saved.items()),'preserved register/stack'
   return (regs['rax'],trace),seen,set(by)
  else:raise AssertionError(('unsupported instruction',m))
  pc=nxt
 raise AssertionError('unterminated')
