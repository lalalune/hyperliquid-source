# MIT. Adapted from worker12 ed3b5d3c8 writer-pending static interpreter.
# Added independent compiled-body decoding and NEG/JO/JAE semantics.
import itertools
from capstone.x86 import X86_OP_IMM, X86_OP_REG
MASK=(1<<64)-1
def interpret(case, instructions, lsda, image, roles, START, END, coverage, edges):
    capacity, base, fault, second, *chunks = case
    memory = {}
    regs = {'rdi': 0x100000000, 'rsp': 0x300000000}
    def put(address, value, size):
        for n in range(size): memory[(address+n)&MASK] = (value >> (n*8)) & 255
    def get(address, size):
        if address in image.relative and size == 8: return image.relative[address]
        # Unexpected accesses fail instead of silently furnishing zero storage.
        return sum(memory[(address+n)&MASK] << (n*8) for n in range(size))
    for offset, value in [(0,capacity),(8,base),(16,len(chunks))]: put(regs['rdi']+offset,value,8)
    for index, value in enumerate(chunks):
        put((base+296*index+168)&MASK,value,8)
        put((base+296*index+176)&MASK,0x200000000+4096*index,8)
    def reg(name): return {'eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)
    def address(o, ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def val(o, ins):
        mask=(1<<(8*o.size))-1
        if o.type == X86_OP_IMM: return o.imm&mask
        if o.type == X86_OP_REG: return regs.get(reg(ins.reg_name(o.reg)),0)&mask
        return get(address(o,ins),o.size)
    def write(o,v,ins):
        v &= (1<<(8*o.size))-1
        if o.type == X86_OP_REG: regs[reg(ins.reg_name(o.reg))]=v
        else: put(address(o,ins),v,o.size)
    pc=START; trace=[]; z=sign=carry=overflow=False; outcome=0
    for _ in range(2000):
        ins=instructions[pc]; coverage.add(pc); regs['rip']=pc+ins.size; nxt=pc+ins.size
        a=ins.operands; op=ins.mnemonic
        if op in ('push','pop','nop'): pass
        elif op in ('mov','movabs'): write(a[0],val(a[1],ins),ins)
        elif op=='lea': write(a[0],address(a[1],ins),ins)
        elif op=='neg':
            x=val(a[0],ins);write(a[0],-x,ins);carry=x!=0;overflow=x==(1<<(8*a[0].size-1))
        elif op in ('add','xor','inc','dec','shl','imul'):
            x=val(a[0],ins)
            if op=='add': v=x+val(a[1],ins)
            elif op=='xor': v=x^val(a[1],ins)
            elif op=='inc': v=x+1
            elif op=='dec': v=x-1
            elif op=='shl': v=x<<val(a[1],ins)
            else: v=val(a[1],ins)*val(a[2],ins)
            write(a[0],v,ins); z=(v&((1<<(8*a[0].size))-1))==0; sign=bool(v&(1<<(8*a[0].size-1)))
        elif op in ('test','cmp'):
            x,y=val(a[0],ins),val(a[1],ins)
            v=x&y if op=='test' else x-y
            z=(v&((1<<(8*a[0].size))-1))==0; sign=bool(v&(1<<(8*a[0].size-1)))
        elif op in ('je','jne','js','jns','jo','jae'):
            take={'je':z,'jne':not z,'js':sign,'jns':not sign,'jo':overflow,'jae':not carry}[op]
            if take: nxt=val(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=val(a[0],ins)
            if op=='jmp' and START<=dest<END: nxt=dest
            else:
                role=roles[dest]
                if role=='R': outcome=regs['rdi']; break
                if role=='!': outcome=999; break
                pointer=regs['rdi']; token=None
                if role=='F':
                    assert regs['rdx']==0
                    trace.append(f'F:{pointer}:{regs["rsi"]}')
                else:
                    trace.append(f'{role}:{pointer}')
                    index=((pointer-base)&MASK)//296
                    assert (pointer-base)&MASK == index*296 and index<len(chunks)
                    if role=='B' and index==fault: token=100+index
                    if role=='E' and index==second: token=200+index
                for register in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11'):
                    regs[register]=0xdead000000000000
                if token is not None:
                    pads=[r[2] for r in lsda if r[0]<=pc<r[1]]
                    if not pads or pads==[0]: outcome=token; break
                    nxt,=pads; regs['rax']=token
                elif op=='jmp': break
        elif op=='ret': break
        else: raise AssertionError((hex(pc),op))
        pc=nxt
    else: raise AssertionError('unterminated')
    return f'{",".join(trace) or "-"} {outcome}'

def cases():
    caps=[0,1,4,(1<<63)-1,1<<63,(1<<63)+1,MASK]
    chunks=[0,1,7,(1<<59)-1,1<<59,(1<<63)-1,1<<63,(1<<63)+1,MASK]
    for n in range(5):
        patterns=[tuple([x]*n) for x in chunks]
        if n: patterns += [tuple(chunks[(i+j)%len(chunks)] for j in range(n)) for i in range(len(chunks))]
        for cap,base,pattern in itertools.product(caps,[0x400000000,MASK-511],patterns):
            for fault,second in itertools.product(range(n+1),repeat=2):
                yield (cap,base,fault,second,*pattern)
