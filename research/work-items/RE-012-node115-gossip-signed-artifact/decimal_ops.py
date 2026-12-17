"""Packed decimal operations for JSON floats and index error text."""
import capstone as cs
from staking_listed_set115 import Insn, R14, RDI, R11


def install(machine):
    lo,hi=0x5d0e58b,0x5d0e60a
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    ops={}
    for op in md.disasm(machine.read_code(lo,hi-lo),lo):
        if op.mnemonic in ('pmuludq','pmulhuw','pmullw','psubw','paddq','psllw','pslld',
                            'psrlw','psrlq','pshufd','pcmpgtb'):
            ops[op.address]=op
            machine.cache[op.address]=Insn(op.address,op.size,'decimal')
    pc=0x1689495
    op=next(md.disasm(machine.read_code(pc,7),pc))
    assert (op.mnemonic,op.op_str)==('pinsrw','xmm0, word ptr [rdi + r11*2], 1')
    machine.cache[pc]=Insn(pc,op.size,'digit_pair')
    core=machine.step

    def step(row):
        if row.op=='digit_pair':
            addr=machine.regs[RDI]+2*machine.regs[R11]
            word=machine.memory.read(addr,2)
            machine.xmm[0]=(machine.xmm[0]&~0xffff0000)|(word<<16)
            return row.next
        if row.op!='decimal':
            return core(row)
        op=ops[row.va]
        a,b=op.operands[:2]
        reg=lambda operand: int(op.reg_name(operand.reg).removeprefix('xmm'))
        dst=reg(a)
        x=machine.xmm[dst]
        if b.type==cs.CS_OP_REG:
            y=machine.xmm[reg(b)]
        elif b.type==cs.CS_OP_IMM:
            y=b.imm
        else:
            assert op.reg_name(b.mem.base)=='r14' and not b.mem.index
            y=machine.memory.read(machine.regs[R14]+b.mem.disp,16)
        name=op.mnemonic
        if name=='pshufd':
            order=op.operands[2].imm
            result=sum(((y>>(32*((order>>(2*i))&3)))&0xffffffff)<<(32*i) for i in range(4))
        else:
            w=64 if name=='pmuludq' else {'w':16,'d':32,'q':64,'b':8}[name[-1]]
            mask=(1<<w)-1
            result=0
            for shift in range(0,128,w):
                l,r=(x>>shift)&mask,(y>>shift)&mask
                if name=='pmuludq':
                    v=(l&0xffffffff)*(r&0xffffffff)
                elif name=='pmulhuw':
                    v=(l*r)>>16
                elif name=='pmullw':
                    v=l*r
                elif name=='psubw':
                    v=l-r
                elif name=='paddq':
                    v=l+r
                elif name.startswith('psll'):
                    v=l<<y
                elif name.startswith('psrl'):
                    v=l>>y
                else:
                    assert name=='pcmpgtb'
                    v=mask if l^128>r^128 else 0
                result|=(v&mask)<<shift
        machine.xmm[dst]=result
        return row.next
    machine.step=step
