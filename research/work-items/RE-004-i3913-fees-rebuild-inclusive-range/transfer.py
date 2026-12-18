# SPDX-License-Identifier: MIT
"""Finite acyclic symbolic CFG transfer; no concrete target instruction execution."""
import copy
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
U=(1<<64)-1
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); CS.detail=True

def pack(x,n=8):
    if isinstance(x,int): return list((x % (1<<(8*n))).to_bytes(n,'little'))
    return [(x,j) for j in range(n)]
def unpack(v):
    if all(isinstance(x,int) for x in v): return int.from_bytes(v,'little')
    if isinstance(v[0],tuple) and len(v[0])==2 and v[0][1]==0 and all(x==0 for x in v[1:]): return v[0][0]
    assert all(isinstance(x,tuple) and x[0]==v[0][0] and x[1]==j for j,x in enumerate(v)),v
    return v[0][0]
def plus(x,y):
    if x==('worker',): x=('ptr','worker',0)
    if isinstance(x,int) and isinstance(y,int): return (x+y)&U
    if isinstance(x,tuple) and x[0]=='ptr': return ('ptr',x[1],x[2]+y)
    return ('add',x,y)
def cond(c,x,y): return x if x==y else ('if',c,x,y)

def analyze(body,start,bindings):
    ins=list(CS.disasm(body,start)); assert sum(i.size for i in ins)==len(body)
    index={i.address:i for i in ins}
    covered=set(); leaves=[]
    aliases={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','edi':'rdi','esi':'rsi','r8d':'r8','r9d':'r9','r14d':'r14','al':'rax'}
    saved=['rbx','rbp','r12','r13','r14','r15']
    regs={r:pack(('entry',r)) for r in saved+['rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11']}
    for r,space in [('rsp','stack'),('rdi','out'),('rsi','range'),('rdx','capture')]:regs[r]=pack(('ptr',space,0))
    mem={}
    def put(space,offset,data):
        for j,b in enumerate(data):mem[space,offset+j]=b
    put('range',0,pack(('first',)));put('range',8,pack(('last',)));put('range',16,pack(('exhausted',),1))
    put('capture',0,[('capture-byte',j) for j in range(56)])
    put('tls',0,pack(('worker',)))
    # Abstract worker null/non-null test; address addition selects worker cell.
    put('worker',0x110,pack(('ptr','registry',0)))
    put('registry-cell',0,pack(('ptr','registry',0)))
    put('registry',0x208,pack(('available',)))
    pending=[(start,regs,mem,None,[],[],set())]
    while pending:
        pc,regs,mem,flags,path,calls,visited=pending.pop()
        def rn(op): return aliases.get(CS.reg_name(op.reg),CS.reg_name(op.reg))
        def loc(op):
            assert op.mem.index==0 and op.mem.segment==0
            if CS.reg_name(op.mem.base)=='rip': return ('ptr','absolute',pc+i.size+op.mem.disp)
            base=unpack(regs[CS.reg_name(op.mem.base)])
            if base==('worker',):base=('ptr','worker',0)
            return plus(base,op.mem.disp)
        def load(p,n):
            assert p[0]=='ptr',p
            return [mem.get((p[1],p[2]+j),('uninit',p[1],p[2]+j)) for j in range(n)]
        def store(p,v):
            assert p[0]=='ptr' and p[1] in ['stack','out']
            for j,b in enumerate(v):mem[p[1],p[2]+j]=b
        def val(op):
            if op.type==X86_OP_REG:return regs[rn(op)][:op.size]
            if op.type==X86_OP_IMM:return pack(op.imm,op.size)
            assert op.type==X86_OP_MEM
            return load(loc(op),op.size)
        def write(op,v):
            assert len(v)==op.size
            if op.type==X86_OP_REG:
                name=rn(op)
                regs[name]=v+[0]*4 if op.size==4 else v+regs.get(name,[])[len(v):] if op.size==1 else v
            else:store(loc(op),v)
        def scalar(op):return unpack(val(op))
        while True:
            assert pc in index and pc not in visited
            visited.add(pc);covered.add(pc);i=index[pc];o=i.operands;m=i.mnemonic; nxt=pc+i.size
            if m=='push':
                v=val(o[0]);p=plus(unpack(regs['rsp']),-8);regs['rsp']=pack(p);store(p,v)
            elif m=='pop':
                p=unpack(regs['rsp']);write(o[0],load(p,8));regs['rsp']=pack(plus(p,8))
            elif m in ['mov','movups','movaps','movdqu']:
                write(o[0],val(o[1]))
            elif m=='lea':write(o[0],pack(loc(o[1])))
            elif m=='pcmpeqd':
                assert o[0].reg==o[1].reg;write(o[0],[255]*16)
            elif m=='xor':
                assert o[0].reg==o[1].reg;write(o[0],pack(0,o[0].size));flags=('cmp',0,0)
            elif m in ['add','sub','inc']:
                a=scalar(o[0]);b=1 if m=='inc' else scalar(o[1])
                if m=='sub':
                    value=plus(a,-b) if isinstance(b,int) else ('sub',a,b)
                    flags=('cmp',a,b)
                else:value=plus(a,b)
                write(o[0],pack(value,o[0].size))
            elif m=='cmp':flags=('cmp',scalar(o[0]),scalar(o[1]))
            elif m=='test':
                assert o[0].reg==o[1].reg;flags=('cmp',scalar(o[0]),0)
            elif m in ['cmovb','cmovae','cmova','sete']:
                _,a,b=flags
                if m=='sete':write(o[0],pack(cond(('eq',a,b),1,0),1))
                else:
                    dest,src=scalar(o[0]),scalar(o[1])
                    c=('lt',a,b) if m!='cmova' else ('gt',a,b)
                    x,y=(dest,src) if m=='cmovae' else (src,dest)
                    write(o[0],pack(cond(c,x,y),o[0].size))
            elif m.startswith('j'):
                dest=o[0].imm;assert dest in index
                if m=='jmp':nxt=dest
                else:
                    _,a,b=flags
                    pred=({'ja':'gt','jne':'ne','je':'eq'}[m],a,b)
                    pending.append((dest,copy.deepcopy(regs),copy.deepcopy(mem),flags,path+[(pred,True)],copy.deepcopy(calls),visited.copy()))
                    path=path+[(pred,False)]
            elif m=='call':
                dest=o[0].imm if o[0].type==X86_OP_IMM else loc(o[0])[2]
                name=bindings[dest]
                args={r:unpack(regs[r]) for r in ['rdi','rsi','rdx','rcx','r8','r9']}
                if name=='tls_cell':assert args['rdi']==0; event=(name,False); result=('ptr','tls',0)
                elif name=='REGISTRY':event=(name,);result=('ptr','registry-cell',0)
                elif name=='maximal':
                    assert args['rdi']==('ptr','out',0)
                    event=(name,tuple(unpack(load(plus(args['rsi'],j),8)) for j in [0,8,16]));result=('clobber',)
                elif name=='traverse':
                    sp=unpack(regs['rsp']);length=unpack(load(sp,8));consumer=unpack(load(plus(sp,8),8));origin=unpack(load(consumer,8))
                    event=(name,tuple(args[r] for r in ['rdi','rsi','rdx','rcx','r8','r9']),length,
                        unpack(load(origin,8)),tuple(load(plus(consumer,8),56)),
                        unpack(load(plus(origin,-16),8)),unpack(load(plus(origin,-8),8)))
                    result=('clobber',)
                else:raise AssertionError(name)
                calls.append(event)
                for r in ['rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11']:regs[r]=pack(('clobber',r))
                regs['rax']=pack(result);flags=None
            elif m=='ret':
                assert unpack(regs['rsp'])==('ptr','stack',0) and unpack(regs['rax'])==('ptr','out',0)
                assert all(regs[r]==pack(('entry',r)) for r in saved)
                output=tuple((k[1],v) for k,v in sorted(mem.items()) if k[0]=='out')
                leaves.append((path,calls,output));break
            else:raise AssertionError((hex(pc),m))
            pc=nxt
    assert covered==set(index),(len(covered),len(index))
    return sorted(leaves,key=repr),len(index)
