# MIT. Bounded static interpreter for the post-lookup accumulation block.
# No target or compiler code is executed. Helper returns are abstract summaries.
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
BASE=0x3c1a3f0;MASK=(1<<64)-1;CELL=0x10000000
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True

def transfer(body,lhs,fee):
 ins={i.address:i for i in md.disasm(body,BASE)}
 r={'rax':CELL,'rbx':fee};memory={CELL:lhs};carry=False;pc=BASE+217;seen=set();calls=[]
 def name(op):
  n=md.reg_name(op.reg)
  return {'edi':'rdi','esi':'rsi','eax':'rax','ecx':'rcx','edx':'rdx'}.get(n,n)
 def address(i,op):
  m=op.mem;assert not m.index and not m.segment
  return ((i.address+i.size if md.reg_name(m.base)=='rip' else r[md.reg_name(m.base)])+m.disp)&MASK
 def value(i,op):
  if op.type==X86_OP_REG:return r[name(op)]&((1<<(op.size*8))-1)
  if op.type==X86_OP_IMM:return op.imm&MASK
  assert op.type==X86_OP_MEM
  return memory[address(i,op)]
 for _ in range(50):
  i=ins[pc];seen.add(pc);ops=i.operands;pc+=i.size
  if i.mnemonic=='mov':
   val=value(i,ops[1])
   if ops[0].type==X86_OP_MEM:
    assert i.address==BASE+228 and address(i,ops[0])==CELL
    return val,calls,seen
   r[name(ops[0])]=val
  elif i.mnemonic=='add':
   total=value(i,ops[0])+value(i,ops[1]);carry=total>MASK;r[name(ops[0])]=total&MASK
  elif i.mnemonic in ('jb','jmp'):
   if i.mnemonic=='jmp' or carry:pc=value(i,ops[0])
  elif i.mnemonic=='lea':r[name(ops[0])]=address(i,ops[1])
  elif i.mnemonic=='xor':
   assert name(ops[0])==name(ops[1]);r[name(ops[0])]=0;carry=False
  elif i.mnemonic=='cmovae':
   if not carry:r[name(ops[0])]=value(i,ops[1])
  elif i.mnemonic=='call':
   assert ops[0].type==X86_OP_MEM
   calls.append((address(i,ops[0]),r['rdi'],r['rsi']))
   for k in ('rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11'):r[k]=0xbad00000
   carry=True # flags are caller-clobbered; subsequent add must replace them.
  else:raise AssertionError(i.mnemonic)
 raise AssertionError('no terminal store')

def checks(body):
 values=[0,1,2,7,255,1<<32,(1<<63)-1,1<<63,MASK-2,MASK-1,MASK]
 seen=set();cases=0
 for lhs in values:
  for fee in values:
   got,calls,vis=transfer(body,lhs,fee)
   assert got==min(lhs+fee,MASK)
   assert calls==([] if lhs+fee<=MASK else [(0x64e4ea8,0,0x6493948)])
   seen|=vis;cases+=1
 return dict(cases=cases,instruction_addresses=sorted(seen))
