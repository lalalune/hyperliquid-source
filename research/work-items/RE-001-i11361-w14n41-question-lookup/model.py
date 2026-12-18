# SPDX-License-Identifier: MIT
"""Instruction interpretation only. No native target execution."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
BASE=0x469b1d0
MASK=(1<<64)-1

def interpret(code, key, limit, n, pkey, present, count2, qkey, present2, tag1, idx1, tag2, idx2, tag3, idx3):
    cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    ins={i.address:i for i in cs.disasm(code,BASE)}
    regs={r:0 for r in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r12','r13','r14','r15')}
    regs.update(rdi=0x1000,rsi=key,rdx=0x2000,rcx=0x3000,rsp=0x800000)
    mem={};visited=set();calls=[];drops=0;lookups=0
    def put(a,n,v):
        for j in range(n):mem[a+j]=(v>>(8*j))&255
    def get(a,n):return sum(mem[a+j]<<(8*j) for j in range(n))
    def blob(a,b):
        for j,v in enumerate(b):mem[a+j]=v
    def bytes_at(a,n):return bytes(mem[a+j] for j in range(n))
    blob(0x1000,b'\xa5'*112)
    blob(0x2000,b'\xcc'*0x200);blob(0x3000,b'\xdd'*0x200)
    put(0x2130,8,n);put(0x2128,8,0x4000 if present else 0);put(0x21b0,8,limit)
    put(0x30a0,8,count2);put(0x3098,8,0x5000 if present2 else 0)
    put(0x4070,8,pkey);put(0x5058,8,qkey)
    original=dict(mem)
    def canon(n):
        return {'eax':'rax','ax':'rax','al':'rax','ecx':'rcx','cx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp','r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15'}.get(n,n)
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
    pc=BASE;zero=False;carry=False
    for step in range(1000):
        i=ins[pc];visited.add(pc);pc+=i.size;m=i.mnemonic;op=i.operands
        if m=='push':regs['rsp']-=8;put(regs['rsp'],8,read(op[0],i))
        elif m=='pop':write(op[0],i,get(regs['rsp'],8));regs['rsp']+=8
        elif m in ('mov','movzx','movups','movaps'):write(op[0],i,read(op[1],i))
        elif m=='lea':write(op[0],i,address(op[1],i))
        elif m=='cmp':
            a,b=read(op[0],i),read(op[1],i);zero=a==b;carry=a<b
        elif m=='test':zero=(read(op[0],i)&read(op[1],i))==0
        elif m in ('add','sub','xor'):
            a,b=read(op[0],i),read(op[1],i);v=a+b if m=='add' else a-b if m=='sub' else a^b;write(op[0],i,v);zero=v==0
        elif m=='imul':write(op[0],i,read(op[1],i)*read(op[2],i))
        elif m=='shl':write(op[0],i,read(op[0],i)<<read(op[1],i))
        elif m in ('je','jne','jmp','jae'):
            if m=='jmp' or (zero if m=='je' else not carry if m=='jae' else not zero):pc=read(op[0],i)
        elif m=='call':
            target=op[0].imm if op[0].type==X86_OP_IMM else address(op[0],i)
            calls.append((i.address,target))
            if target==0x47172c0:
                assert regs['rdx']==key
                regs['rax']=0x12345678 # Opaque bucket-helper token, no algorithm modeled.
            elif target in (0x3ed2b10,0x3ed24b0):
                assert regs['rsi']==0x12345678 and get(regs['rdx'],8)==key
                if target==0x3ed2b10:
                    assert regs['rdi']==0x2120
                    assert lookups<2
                    regs['rax'],regs['rdx']=[(tag1,idx1),(tag2,idx2)][lookups];lookups+=1
                else:
                    assert regs['rdi']==0x3090
                    regs['rax'],regs['rdx']=tag3,idx3
            elif target==0x46ec470:
                assert get(regs['rdi'],2)==253;drops+=1
            elif target==0x64df620:
                return f"bounds:{regs['rdi']}:{regs['rsi']}|{drops}",visited,calls
            else:raise AssertionError(f'unmodeled call {target:x}')
        elif m=='ret':
            assert regs['rax']==0x1000 and regs['rsp']==0x800000
            assert all(mem[a]==v for a,v in original.items() if a>=0x2000), 'borrowed input mutated'
            return bytes_at(0x1000,112).hex()+f'|{drops}',visited,calls
        else:raise AssertionError((hex(i.address),m))
    raise AssertionError('step limit')
