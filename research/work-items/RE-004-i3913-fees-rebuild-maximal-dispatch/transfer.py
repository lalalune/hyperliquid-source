# SPDX-License-Identifier: MIT
"""Bounded symbolic transfer checker for the two dispatcher instruction streams.
Not a target runner: memory contains named bytes/pointers, calls have summaries.
"""
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
MASK=(1<<64)-1

def plus(x,n):
    if isinstance(x,int): return (x+n)&MASK
    return (x[0],x[1]+n)
def analyze(code,base,bindings,scenario):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins={i.address:i for i in md.disasm(code,base)}
    assert sum(i.size for i in ins.values())==len(code)
    saved=['rbx','rbp','r12','r13','r14','r15']
    regs={r:('saved_'+r,0) for r in saved}
    regs.update(rsp=('stack',0),rdi=('out',0),rsi=('capture',0))
    mem={};events=[];seen=set();tls_reads=0;initialized=False
    first,second,same=scenario
    workers=[('initial',0) if first else 0,('reloaded',0) if second else 0]
    def reg(n):
        n={'eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi','ecx':'rcx'}.get(n,n)
        return regs[n]
    def setreg(n,v):
        n={'eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi','ecx':'rcx'}.get(n,n)
        regs[n]=v
    def read(a,size):
        if a==bindings['tls_got']:return MASK-0x487
        if a==bindings['initialize']:return ('fn_initialize',0)
        if a==bindings['memcpy']:return ('fn_memcpy',0)
        if a==('registry_cell',0):return ('registry',0)
        if a==('reloaded',0x110):return ('registry' if same else 'other_registry',0)
        if isinstance(a,tuple) and a[0]=='capture':
            return tuple(('capture_byte',j) for j in range(a[1],a[1]+size))
        value=mem.get(a);assert value is not None,('unknown read',a,size)
        assert value[0]==size
        return value[1]
    def address(o,i):
        m=o.mem
        assert not m.index
        b=i.reg_name(m.base)
        if b=='rip':return i.address+i.size+m.disp
        return plus(reg(b),m.disp) if b else m.disp
    def val(o,i):
        nonlocal tls_reads
        if o.type==X86_OP_IMM:return o.imm&MASK
        if o.type==X86_OP_REG:return reg(i.reg_name(o.reg))
        assert o.type==X86_OP_MEM
        if i.reg_name(o.mem.segment)=='fs':
            assert address(o,i)==MASK-0x487
            assert tls_reads<2
            if tls_reads: assert initialized
            v=workers[tls_reads];tls_reads+=1;return v
        return read(address(o,i),o.size)
    def write(o,i,v):
        if o.type==X86_OP_REG:setreg(i.reg_name(o.reg),v)
        else:mem[address(o,i)]=(o.size,v)
    pc=base;equal=None
    for step in range(100):
        assert pc in ins
        i=ins[pc];seen.add(pc);ops=i.operands;m=i.mnemonic;nxt=pc+i.size
        if m=='push':
            regs['rsp']=plus(regs['rsp'],-8);mem[regs['rsp']]=(8,val(ops[0],i))
        elif m=='pop':
            write(ops[0],i,read(regs['rsp'],8));regs['rsp']=plus(regs['rsp'],8)
        elif m=='mov':write(ops[0],i,val(ops[1],i))
        elif m=='lea':write(ops[0],i,address(ops[1],i))
        elif m in ['add','sub']:
            assert ops[1].type==X86_OP_IMM
            write(ops[0],i,plus(val(ops[0],i),ops[1].imm*(1 if m=='add' else -1)))
        elif m=='test':
            a,b=val(ops[0],i),val(ops[1],i);assert a==b;equal=a==0
        elif m=='cmp':equal=val(ops[0],i)==val(ops[1],i)
        elif m in ['je','jne','jmp']:
            if m=='jmp' or equal==(m=='je'):nxt=ops[0].imm
        elif m=='call':
            target=val(ops[0],i)
            names={bindings[k]:k for k in ['local','foreign','queued']}
            if target==('fn_initialize',0):
                assert not initialized;initialized=True;events.append(('initialize',));result=('registry_cell',0)
            elif target==('fn_memcpy',0):
                assert regs['rdx']==136
                data=read(regs['rsi'],136);mem[regs['rdi']]=(136,data)
                events.append(('copy',regs['rsi'],136,data));result=regs['rdi']
            else:
                name=names[target];args=[regs[r] for r in ['rdi','rsi','rdx']]
                if name=='queued':
                    args[2]=(read(regs['rdx'],8),read(plus(regs['rdx'],8),136))
                elif name=='foreign':args.append(regs['rcx'])
                events.append((name,*args));result=('opaque_return',0)
            for r in ['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']:regs[r]=('clobber_'+r,step)
            regs['rax']=result
        elif m=='ret':
            assert regs['rsp']==('stack',0) and regs['rax']==('out',0)
            assert all(regs[r]==('saved_'+r,0) for r in saved)
            assert tls_reads==(1 if first else 2)
            return events,seen,set(ins)
        else:raise AssertionError(('unsupported',m,i.op_str))
        pc=nxt
    raise AssertionError('unbounded CFG')
