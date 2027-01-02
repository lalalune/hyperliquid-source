"""Static instruction projection. Only the independent Rust fixture executes."""
from pathlib import Path
import hashlib, struct, subprocess as sp, sys
import capstone as cs

node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(digest, sys.version, cs.__version__)
frames = sp.check_output(['readelf','-wf',node],text=True).splitlines()
from itertools import product
for a,b in [(0x5378220,0x537aa59),(0x4dcc0a0,0x4dcc41b),(0x4da6910,0x4da6aaf)]:
    line, = [s for s in frames if f'pc={a:016x}..{b:016x}' in s]
    print(line)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
code={}
for a,b in [(0x5378939,0x5378b27),(0x4dcc0a0,0x4dcc0e5),(0x4dcc186,0x4dcc1b3),
            (0x4dcc232,0x4dcc2ca),(0x4dcc319,0x4dcc337),(0x4da6910,0x4da6947),
            (0x4da6a2d,0x4da6a57),(0x4da6a80,0x4da6a96)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
        code[i.address]=i
    if not (i.address+i.size==b):
        raise AssertionError()
def run(tree,slot,tag,short,checks,mutation=0):
    # Enter at the occupied value accessor after the stack reservation.
    mem=bytearray(14000)
    stack=10000
    entry=stack+0x2b0
    struct.pack_into('<4Q',mem,entry,135,1024 if tree else 0,0 if tree else 304,slot)
    struct.pack_into('<4Q',mem,304,11,1024,7,11)
    struct.pack_into('<Q',mem,64,tag)
    struct.pack_into('<3Q',mem,stack+0x118,33,11,0)
    struct.pack_into('<Q',mem,stack+0x130,22)
    mem[stack+0x110]=short
    mem[stack+0x1d0:stack+0x1f0]=bytes(range(31,63))
    for j in range(11):
        at=1024+(64*j if tree else 304*((j+7)%11)+240)
        mem[at:at+64]=bytes([10+j])*64
    r=dict(rdi=entry,rsp=stack,r13=64)
    trace=bytearray()
    def reg(o):
        n=i.reg_name(o.reg)
        return dict(eax='rax',ebx='rbx',esi='rsi',al='rax',bl='rbx').get(n,n)
    def addr(o):return r[i.reg_name(o.mem.base)]+o.mem.disp
    def read(o):
        if o.type==2:return o.imm
        if o.type==1:return r[reg(o)]% (1<<(o.size*8))
        return int.from_bytes(mem[addr(o):addr(o)+o.size],'little')
    def write(o,x):
        if o.type==1:r[reg(o)]=x
        else:mem[addr(o):addr(o)+o.size]=x.to_bytes(o.size,'little')
    pc=0x4da691c
    for _ in range(100):
        if pc==0x4da6a89:
            value=r['rax']
            pc=0x5378a57
        if pc in (0x5378b27,0x5379d60):
            trace.extend(mem[value:value+64])
            trace.append(pc==0x5378b27)
            return trace.hex()
        i=code[pc]
        op=i.mnemonic
        if pc==mutation:op={'jne':'je','je':'jne'}[op]
        pc+=i.size
        u,v,w=(i.operands+[None]*3)[:3]
        if op in ('mov','movdqu','movdqa'):write(u,read(v))
        elif op=='lea':write(u,addr(v))
        elif op=='cmp':eq,lt=read(u)==read(v),read(u)<read(v)
        elif op=='test':eq=(read(u)&read(v))==0
        elif op=='shl':write(u,read(u)<<read(v))
        elif op=='imul':write(u,read(v)*read(w))
        elif op=='xor':write(u,0)
        elif op=='sub':write(u,read(u)-read(v))
        elif op=='add':write(u,read(u)+read(v))
        elif op=='cmovae':
            if not lt:write(u,read(v))
        elif op.startswith('j'):
            if dict(je=eq,jne=not eq,jmp=True,jae=not lt)[op]:pc=read(u)
        elif op=='call':
            dest=read(u)
            a,b=r['rdi'],r['rsi']
            if dest==0x5373ab0:
                if not ((a,b,r['rdx'],r['rcx'])==(value,11,22,33)):
                    raise AssertionError()
                trace.extend([1,mem[a],mem[a+32]])
                r['rax']=checks&1
                checks>>=1
            else:
                event,size,mark={0x4dd7410:(2,20,201),0x4dd0ad0:(3,32,202)}[dest]
                trace.append(event)
                trace.extend(mem[b:b+size])
                mem[a]=mark
        else:raise ValueError(i)
    raise ValueError('loop')
cases=list(product(range(2),range(11),[95,134,134+(1<<32)],range(2),range(4)))
rust=sp.check_output([sys.argv[1]],text=True).splitlines()
if not (len(rust)==len(cases)):
    raise AssertionError()
for c,line in zip(cases,rust):
    if not (run(*c)==line):
        raise AssertionError((c,line,run(*c)))
print('rows',len(rust),'ordered trace sha256',hashlib.sha256(bytes.fromhex(''.join(rust))).hexdigest())
for j in (0,10,13,15,253,264,526):print(cases[j],rust[j])
for pc in [0x5378a64,0x5378a90,0x5378af9,0x5378b21]:
    bad=sum(run(*c,pc)!=line for c,line in zip(cases,rust))
    print(hex(pc),'inverted',bad)
    if not (bad):
        raise AssertionError()
