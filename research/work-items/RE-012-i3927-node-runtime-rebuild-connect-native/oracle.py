# MIT. Instruction interpreter adapted from the prior connect-cancel packet.
import itertools
from capstone.x86 import X86_OP_REG, X86_OP_IMM
BASE, MASK = 0x100000000, (1<<64)-1
coverage, edges = set(), set()
def interpret(case, instructions=None, table_sites=None):
    instructions = ops if instructions is None else instructions
    table_sites = sites if table_sites is None else table_sites
    suspended,stage,socket_stage,kind,saved,raw_fd,fd,fault,replacement = case
    memory={}; regs={'rdi':BASE,'rsp':0x300000000}
    def put(a,v,n):
        for k in range(n): memory[a+k]=(v>>(8*k))&255
    def get(a,n):
        if a in image.relative and n==8: return image.relative[a]
        if a==0x64dfe78 and n==8: return a  # symbolic imported close
        assert all(a+k in memory for k in range(n)),hex(a)
        return sum(memory[a+k]<<(8*k) for k in range(n))
    for offset,v in [(0xe8,suspended),(0x60,stage),(0xc0,socket_stage),(0xbc,kind),(0x61,171),(0x62,205)]:put(BASE+offset,v,1)
    put(BASE+0x68,saved,8);put(BASE+0xb8,raw_fd,4);put(BASE+0xa8,fd,4)
    def reg(name):return {'eax':'rax','edi':'rdi'}.get(name,name)
    def addr(o,ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def val(o,ins):
        if o.type==X86_OP_IMM:return o.imm&((1<<(8*o.size))-1)
        if o.type==X86_OP_REG:return regs[reg(ins.reg_name(o.reg))]&((1<<(8*o.size))-1)
        return get(addr(o,ins),o.size)
    def write(o,v,ins):
        v&=(1<<(8*o.size))-1
        if o.type==X86_OP_REG:regs[reg(ins.reg_name(o.reg))]=v
        else:put(addr(o,ins),v,o.size)
    pc=START;trace='';z=False;outcome=0
    for _ in range(100):
        ins=instructions[pc];coverage.add(pc);regs['rip']=pc+ins.size;nxt=pc+ins.size
        a=ins.operands;op=ins.mnemonic
        if op in ('push','pop'):pass
        elif op in ('mov','movzx'):write(a[0],val(a[1],ins),ins)
        elif op=='lea':write(a[0],addr(a[1],ins),ins)
        elif op in ('cmp','test'):
            x,y=val(a[0],ins),val(a[1],ins)
            z=((x-y if op=='cmp' else x&y)&((1<<(8*a[0].size))-1))==0
        elif op in ('je','jne'):
            if z==(op=='je'):nxt=val(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=val(a[0],ins)
            if op=='jmp':
                assert START<=dest<END;nxt=dest
            else:
                role=ROLES[dest]
                if role=='U':outcome=regs['rdi'];break
                if role=='!':outcome=999;break
                if role=='C':
                    assert regs['rdi']<=0xffffffff
                    trace+=f'C{regs["rdi"]},'
                else:
                    if role=='D':
                        assert regs['rdi']==BASE+0x90
                        if replacement<=0xffffffff:put(BASE+0xa8,replacement,4)
                    elif role=='R':assert regs['rdi']==BASE+0x90
                    elif role=='E':
                        assert regs['rdi'] in (BASE+0x68,BASE+0x70)
                        if regs['rdi']==BASE+0x70:role='P'
                    trace+=role
                    if fault&(1<<(ord(role)%32)):
                        landing=[row[2] for row in table_sites if row[0]<=pc<row[1]]
                        if not landing or landing==[0]:outcome=ord(role);break
                        nxt,=landing;regs['rax']=ord(role)
        elif op=='ret':break
        else:raise AssertionError((hex(pc),op))
        pc=nxt
    else:raise AssertionError('unterminated')
    return f'{trace or "-"} {get(BASE+0xa8,4)} {get(BASE+0x61,1)} {get(BASE+0x62,1)} {outcome}'

def cases():
    baseline=[3,4,3,3,1,17,23,0,1<<32]
    for field in range(4):
        for v in range(256):
            c=baseline.copy();c[field]=v;yield tuple(c)
    faults=[sum(1<<(ord(c)%32) for c,b in zip('DREP',bits) if b) for bits in itertools.product([0,1],repeat=4)]
    # Raw descriptors are u32 bit patterns; no OS calls occur. Noncanonical
    # union discriminants/upper bits are branch controls, not live objects.
    yield from itertools.product([2,3],[2,3,4],[2,3],[0,1,3],
        [0,1,3,0x10000,0x10003,MASK],[0,0xffffffff],
        [0,1,0x7fffffff,0x80000000,0xffffffff],faults,[1<<32,0xffffffff,42])
