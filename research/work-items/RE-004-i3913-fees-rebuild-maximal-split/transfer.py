# SPDX-License-Identifier: MIT
"""Scoped static symbolic transfer. No executable target or emulator is used."""
import copy
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
U=(1<<64)-1
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);CS.detail=True

def pack(v,n=8):
    if isinstance(v,int):return list((v% (1<<(8*n))).to_bytes(n,'little'))
    return [(v,j) for j in range(n)]
def unpack(v):
    if all(isinstance(x,int) for x in v):return int.from_bytes(v,'little')
    if all(isinstance(x,tuple) and len(x)==2 and x[0]==v[0][0] and x[1]==j for j,x in enumerate(v)):return v[0][0]
    raise AssertionError(('mixed scalar',v))
def add(a,b):
    if isinstance(a,int) and isinstance(b,int):return (a+b)&U
    if isinstance(a,tuple) and a[0]=='ptr':return ('ptr',a[1],a[2]+b)
    if b==0:return a
    if a==0:return b
    return ('add',*sorted([a,b],key=repr))
def analyze(body,start,bindings,direction,tags,caps):
    ins=list(CS.disasm(body,start));assert sum(i.size for i in ins)==len(body)
    ix={i.address:i for i in ins};covered=set();leaves=[]
    alias={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','edi':'rdi','esi':'rsi','ebp':'rbp','bpl':'rbp','al':'rax','dl':'rdx'}
    alias.update({f'r{x}d':f'r{x}' for x in range(8,16)})
    saved=['rbx','rbp','r12','r13','r14','r15']
    regs={r:pack(('entry',r)) for r in saved+['rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11']}
    for r,s in [('rsp','stack'),('rdi','out'),('rsi','range'),('rdx','capture')]:regs[r]=pack(('ptr',s,0))
    mem={}
    def put(space,offset,v):
        for j,b in enumerate(v):mem[space,offset+j]=b
    for j in range(3):put('range',j*8,pack(('range',j)))
    for j in range(4):put('capture',j*8,pack(('opaque',j)))
    put('capture',32,pack(('low',)));put('capture',40,pack(('high',)))
    put('capture',48,pack(direction,1));put('capture',49,[('tail',j) for j in range(7)])
    pending=[(start,regs,mem,None,[],[],set())]
    while pending:
        pc,regs,mem,flags,path,calls,visited=pending.pop()
        def rn(o):return alias.get(CS.reg_name(o.reg),CS.reg_name(o.reg))
        def loc(o):
            assert o.mem.segment==0
            if CS.reg_name(o.mem.base)=='rip':return ('ptr','absolute',pc+i.size+o.mem.disp)
            base=unpack(regs[CS.reg_name(o.mem.base)])
            offset=o.mem.disp
            if o.mem.index:offset+=unpack(regs[CS.reg_name(o.mem.index)])*o.mem.scale
            return add(base,offset)
        def load(p,n):
            assert p[0]=='ptr',p
            return [mem.get((p[1],p[2]+j),('uninit',)) for j in range(n)]
        def store(p,v):
            assert p[0]=='ptr' and p[1] in ['stack','out']
            for j,b in enumerate(v):mem[p[1],p[2]+j]=b
        def val(o):
            if o.type==X86_OP_REG:return regs[rn(o)][:o.size]
            if o.type==X86_OP_IMM:return pack(o.imm,o.size)
            assert o.type==X86_OP_MEM
            return load(loc(o),o.size)
        def scalar(o):return unpack(val(o))
        def write(o,v):
            assert len(v)==o.size
            if o.type==X86_OP_REG:
                n=rn(o);regs[n]=v+[0]*4 if o.size==4 else v+regs.get(n,[])[len(v):] if o.size==1 else v
            else:store(loc(o),v)
        def pred(kind):
            t,a,b,width=flags
            if kind in ['e','ne']:
                assert isinstance(a,int) and isinstance(b,int),(kind,flags)
                r=a==b;return r if kind=='e' else not r
            assert kind=='b'
            if t=='sub':return ('borrow',a,b)
            assert t=='add';return ('carry',*sorted([a,b],key=repr))
        while True:
            assert pc in ix and pc not in visited,(hex(pc),'cycle or extent')
            visited.add(pc);covered.add(pc);i=ix[pc];o=i.operands;m=i.mnemonic;nxt=pc+i.size
            if m=='push':
                v=val(o[0]);p=add(unpack(regs['rsp']),-8);regs['rsp']=pack(p);store(p,v)
            elif m=='pop':
                p=unpack(regs['rsp']);write(o[0],load(p,8));regs['rsp']=pack(add(p,8))
            elif m in ['mov','movups','movaps','movdqu']:write(o[0],val(o[1]))
            elif m=='movzx':write(o[0],val(o[1])+[0]*(o[0].size-o[1].size))
            elif m=='lea':write(o[0],pack(loc(o[1])))
            elif m=='xor':
                if o[0].type==o[1].type==X86_OP_REG and o[0].reg==o[1].reg:v=0
                else:v=scalar(o[0])^scalar(o[1])
                write(o[0],pack(v,o[0].size));flags=('cmp',v,0,o[0].size)
            elif m in ['sub','add']:
                a,b=scalar(o[0]),scalar(o[1]);flags=(m,a,b,o[0].size)
                v=add(a,-b) if m=='sub' and isinstance(b,int) else ('sub',a,b) if m=='sub' else add(a,b)
                write(o[0],pack(v,o[0].size))
            elif m in ['shr','shl']:
                a,b=scalar(o[0]),scalar(o[1]);v=(a>>b if m=='shr' else a<<b) if isinstance(a,int) else (m,a,b)
                write(o[0],pack(v,o[0].size));flags=('cmp',v,0,o[0].size)
            elif m=='cmp':flags=('cmp',scalar(o[0]),scalar(o[1]),o[0].size)
            elif m=='test':
                assert o[0].reg==o[1].reg;flags=('cmp',scalar(o[0]),0,o[0].size)
            elif m in ['sete','setne']:write(o[0],pack(int(pred(m[3:])),1))
            elif m in ['cmove','cmovne']:
                if pred(m[4:]):write(o[0],val(o[1]))
            elif m.startswith('j'):
                dest=o[0].imm;assert dest in ix
                if m=='jmp':nxt=dest
                else:
                    q=pred({'jb':'b','je':'e','jne':'ne'}[m])
                    if isinstance(q,bool):nxt=dest if q else nxt
                    else:
                        pending.append((dest,copy.deepcopy(regs),copy.deepcopy(mem),flags,path+[(q,True)],copy.deepcopy(calls),visited.copy()))
                        path=path+[(q,False)]
            elif m=='call':
                dest=o[0].imm if o[0].type==X86_OP_IMM else loc(o[0])[2];name=bindings[dest]
                if name in ['SUB_FAILURE','ADD_FAILURE']:
                    assert unpack(regs['rdi']) in [bindings[name+'_location'], ('ptr','absolute',bindings[name+'_location'])]
                    leaves.append((path,calls+[(name,)],()));break
                if name=='split_join':
                    f=unpack(regs['rsi']);frame=load(f,136)
                    assert all(x==('uninit',) for x in frame[129:]),'left tail unexpectedly initialized'
                    calls.append((name,tuple(frame[:129])))
                    output=unpack(regs['rdi'])
                    for row in range(2):
                        words=[tags[row],caps[row],('result-pointer',row),('result-length',row)]
                        for j,v in enumerate(words):store(add(output,row*32+j*8),pack(v))
                elif name=='RELEASE':calls.append((name,unpack(regs['rdi']),unpack(regs['rsi']),unpack(regs['rdx'])))
                else:raise AssertionError(name)
                for r in ['rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11']:regs[r]=pack(('clobber',r))
                for j in range(16):regs[f'xmm{j}']=pack(('clobber-xmm',j),16)
                flags=None
            elif m=='ret':
                assert unpack(regs['rax'])==('ptr','out',0) and unpack(regs['rsp'])==('ptr','stack',0)
                assert all(regs[r]==pack(('entry',r)) for r in saved)
                output=tuple(v for k,v in sorted(mem.items()) if k[0]=='out')
                assert len(output)==32
                leaves.append((path,calls,output));break
            else:raise AssertionError((hex(pc),m))
            pc=nxt
    return sorted(leaves,key=repr),covered,set(ix)
