# MIT. Bounded static interpreter for the post-lookup accumulation block.
# No target or compiler code is executed. Helper returns are abstract summaries.
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
BASE=0x3c1a250;MASK=(1<<64)-1;CELL=0x10000000
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True

def transfer(body,lhs,fee,secondary):
 ins={i.address:i for i in md.disasm(body,BASE)}
 offset=0 if secondary else 8
 r={'rax':CELL,'rbx':fee};memory={CELL+offset:lhs};carry=False;pc=BASE+(305 if secondary else 228);seen=set();calls=[]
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
    assert i.address==BASE+(316 if secondary else 240) and address(i,ops[0])==CELL+offset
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
 seen=set();cases=0;paired=0;zero=0
 # The original early return is checked without executing captured instructions.
 ins=list(md.disasm(body,BASE))
 assert ins[0].mnemonic=='test' and ins[0].op_str=='rcx, rcx'
 assert ins[1].mnemonic=='je' and ins[1].operands[0].imm==BASE+333
 assert next(i for i in ins if i.address==BASE+333).mnemonic=='ret'
 for a in values:
  for b in values:
   for fee in values:
    if fee==0:zero+=1;continue
    expected=[];actual=[]
    for lhs,secondary in [(a,False),(b,True)]:
     got,calls,vis=transfer(body,lhs,fee,secondary)
     assert got==min(lhs+fee,MASK)
     want=[] if lhs+fee<=MASK else [(0x64e4ea8,0,0x6487460)]
     assert calls==want
     expected+=want;actual+=calls;seen|=vis;cases+=1
    assert actual==expected;paired+=1
 return dict(accumulation_cases=cases,paired_cases=paired,zero_fee_cases=zero,instruction_addresses=sorted(seen),zero_return_addresses=[BASE,BASE+3,BASE+333])
