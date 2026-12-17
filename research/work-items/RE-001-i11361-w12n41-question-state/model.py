# SPDX-License-Identifier: MIT
"""Static interpreter for the selected FDE; never executes target machine code.
Only append-key, unsigned decimal, and Vec reserve are helper contracts.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
BASE=0x2f162c0
MASK=(1<<64)-1

def interpret(code, literals, tag, number, capacity, prefix):
    cs=Cs(CS_ARCH_X86,CS_MODE_64); cs.detail=True
    ins={i.address:i for i in cs.disasm(code,BASE)}
    regs={r:0 for r in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r14')}
    regs.update(rdi=0x1000,rsi=0x3000,rsp=0x800000)
    mem={}; visited=set(); grows=[]
    def put(a,n,v):
        for j in range(n): mem[a+j]=(v>>(8*j))&255
    def get(a,n): return sum(mem[a+j]<<(8*j) for j in range(n))
    for a,raw in literals.items():
        for j,v in enumerate(raw): mem[a+j]=v
    put(0x1000,4,tag); put(0x1008,8,number)
    put(0x3000,8,0x2000); put(0x2000,8,capacity); put(0x2008,8,0x4000); put(0x2010,8,len(prefix))
    for j,v in enumerate(prefix): mem[0x4000+j]=v
    def canonical(n):
        return {'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','r8d':'r8'}.get(n,n)
    def address(o,i):
        m=o.mem
        def r(rid):
            n=i.reg_name(rid)
            return i.address+i.size if n=='rip' else regs[canonical(n)] if rid else 0
        return (r(m.base)+r(m.index)*m.scale+m.disp)&MASK
    def read(o,i):
        if o.type==X86_OP_IMM: return o.imm&MASK
        if o.type==X86_OP_REG: return regs[canonical(i.reg_name(o.reg))]&((1<<(8*o.size))-1)
        if o.type==X86_OP_MEM: return get(address(o,i),o.size)
        raise AssertionError('operand')
    def write(o,i,v):
        v &= (1<<(8*o.size))-1
        if o.type==X86_OP_REG: regs[canonical(i.reg_name(o.reg))]=v
        elif o.type==X86_OP_MEM:
            a=address(o,i)
            if 0x4000<=a<0x5000: assert a+o.size<=0x4000+get(0x2000,8), 'write exceeds capacity'
            put(a,o.size,v)
        else: raise AssertionError('destination')
    def append(raw):
        n=get(0x2010,8); cap=get(0x2000,8)
        if n+len(raw)>cap: put(0x2000,8,n+len(raw))
        for j,v in enumerate(raw): mem[0x4000+n+j]=v
        put(0x2010,8,n+len(raw))
    pc=BASE; zero=False
    for step in range(1000):
        i=ins[pc]; visited.add(pc); pc+=i.size; op=i.operands; m=i.mnemonic
        if m=='push': regs['rsp']-=8; put(regs['rsp'],8,read(op[0],i))
        elif m=='pop': write(op[0],i,get(regs['rsp'],8)); regs['rsp']+=8
        elif m in ('mov','movabs'): write(op[0],i,read(op[1],i))
        elif m=='lea': write(op[0],i,address(op[1],i))
        elif m=='cmp': zero=read(op[0],i)==read(op[1],i)
        elif m in ('add','sub','xor'):
            a,b=read(op[0],i),read(op[1],i)
            write(op[0],i,a+b if m=='add' else a-b if m=='sub' else a^b)
        elif m=='inc': write(op[0],i,read(op[0],i)+1)
        elif m in ('je','jne','jmp'):
            if m=='jmp' or (zero if m=='je' else not zero): pc=read(op[0],i)
        elif m=='call':
            target=read(op[0],i)
            assert regs['rdi']==0x2000
            if target==0x2ecabd0: append(bytes(get(regs['rsi']+j,1) for j in range(regs['rdx'])))
            elif target==0x2ee1ee0: append(str(regs['rsi']).encode())
            elif target==0x2ef3770:
                assert regs['rsi']==get(0x2010,8)
                assert (regs['rdx'],regs['rcx'],regs['r8'])==(1,1,1)
                put(0x2000,8,get(0x2010,8)+1); grows.append(i.address)
            else: raise AssertionError(f'unmodeled helper {target:x}')
        elif m=='ret':
            assert regs['rax']==0 and regs['rsp']==0x800000
            assert get(0x1000,4)==tag and get(0x1008,8)==number
            assert bytes(get(0x4000+j,1) for j in range(len(prefix)))==prefix
            return bytes(get(0x4000+j,1) for j in range(get(0x2010,8))),visited,grows
        else: raise AssertionError((hex(i.address),m))
    raise AssertionError('step limit')
