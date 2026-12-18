# SPDX-License-Identifier: MIT
"""Instruction interpretation only. No native target execution."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
BASE=0x2f173b0
MASK=(1<<64)-1

def interpret(code, outer, tag, number, fail_at, name, description):
    cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    ins={i.address:i for i in cs.disasm(code,BASE)}
    regs={r:0 for r in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r12','r13','r14','r15','xmm0')}
    regs.update(rdi=0x1000,rsi=0x2222,rdx=0x3333,rcx=0x4444,rsp=0x800000)
    mem={};visited=set();allocs=[]; calls=[]
    def put(a,n,v):
        for j in range(n):mem[a+j]=(v>>(8*j))&255
    def get(a,n):return sum(mem[a+j]<<(8*j) for j in range(n))
    def blob(a,b):
        for j,v in enumerate(b):mem[a+j]=v
    def bytes_at(a,n):return bytes(mem[a+j] for j in range(n))
    blob(0x1000,b'\xa5'*112)
    blob(0x3000,bytes((i*37+number)&255 for i in range(112)))
    put(0x3000,2,outer)
    if outer==418:
        put(0x3008,8,tag);put(0x3010,8,number);put(0x3018,8,0x4000)
    blob(0x4000,b'\xcc'*48)
    for off,ptr,data in [(0,0x5000,name),(24,0x7000,description)]:
        put(0x4000+off,8,len(data)+17);put(0x4008+off,8,ptr);put(0x4010+off,8,len(data));blob(ptr,data)
    original=dict(mem)
    def canon(n):
        return {'eax':'rax','ax':'rax','ecx':'rcx','cx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp','r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15'}.get(n,n)
    def address(o,i):
        m=o.mem
        def r(rid):
            return 0 if not rid else i.address+i.size if i.reg_name(rid)=='rip' else regs[canon(i.reg_name(rid))]
        return (r(m.base)+r(m.index)*m.scale+m.disp)&MASK
    def read(o,i):
        if o.type==X86_OP_IMM:return o.imm&MASK
        if o.type==X86_OP_REG:return regs[canon(i.reg_name(o.reg))]&((1<<(8*o.size))-1)
        if o.type==X86_OP_MEM:return get(address(o,i),o.size)
        raise AssertionError('operand')
    def write(o,i,v):
        v&=(1<<(8*o.size))-1
        if o.type==X86_OP_REG:
            n=canon(i.reg_name(o.reg))
            if o.size<4:v=(regs[n]&~((1<<(8*o.size))-1))|v
            regs[n]=v
        elif o.type==X86_OP_MEM:put(address(o,i),o.size,v)
        else:raise AssertionError('destination')
    pc=BASE;zero=False
    for step in range(1000):
        i=ins[pc];visited.add(pc);pc+=i.size;m=i.mnemonic;op=i.operands
        if m=='push':regs['rsp']-=8;put(regs['rsp'],8,read(op[0],i))
        elif m=='pop':write(op[0],i,get(regs['rsp'],8));regs['rsp']+=8
        elif m in ('mov','movzx','movups','movaps'):write(op[0],i,read(op[1],i))
        elif m=='lea':write(op[0],i,address(op[1],i))
        elif m=='cmp':zero=read(op[0],i)==read(op[1],i)
        elif m=='test':zero=(read(op[0],i)&read(op[1],i))==0
        elif m in ('add','sub','xor'):
            a,b=read(op[0],i),read(op[1],i);v=a+b if m=='add' else a-b if m=='sub' else a^b;write(op[0],i,v);zero=v==0
        elif m in ('je','jne','jmp'):
            if m=='jmp' or (zero if m=='je' else not zero):pc=read(op[0],i)
        elif m=='call':
            assert op[0].type==X86_OP_MEM
            slot=address(op[0],i);calls.append((i.address,slot))
            if slot==0x64e8be0:
                assert (regs['rsi'],regs['rdx'],regs['rcx'])==(0x2222,0x4444,0x3333)
                blob(regs['rdi'],bytes_at(0x3000,112))
            elif slot==0x64df480:
                n=regs['rdi'];assert n>0
                if len(allocs)+1==fail_at:regs['rax']=0
                else:
                    ptr=0x100000+len(allocs)*0x10000;allocs.append((ptr,n));blob(ptr,b'\xcc'*n);regs['rax']=ptr
            elif slot==0x64df508:
                dst,src,n=regs['rdi'],regs['rsi'],regs['rdx'];assert (dst,n) in allocs
                blob(dst,bytes_at(src,n));regs['rax']=dst
            elif slot==0x64df498:
                return f"oom:{regs['rdi']}:{regs['rsi']}",visited,calls
            else:raise AssertionError(f'unmodeled call {slot:x}')
        elif m=='ret':
            assert regs['rax']==0x1000 and regs['rsp']==0x800000
            assert all(mem[a]==v for a,v in original.items() if a>=0x3000), 'borrowed input mutated'
            strings=[]
            if outer==418 and tag in (0,1):
                for off in (24,48):
                    n=get(0x1000+off,8);ptr=get(0x1008+off,8)
                    assert get(0x1010+off,8)==n
                    assert ptr==1 if n==0 else (ptr,n) in allocs
                    strings.append(bytes_at(ptr,n).hex())
            return bytes_at(0x1000,112).hex()+'|'+'|'.join(strings),visited,calls
        else:raise AssertionError((hex(i.address),m))
    raise AssertionError('step limit')
