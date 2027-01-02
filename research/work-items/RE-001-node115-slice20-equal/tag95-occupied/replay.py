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
for a,b in [(0x5378220,0x537aa59),(0x4dca560,0x4dca721),(0x4da5820,0x4da5946)]:
    line, = [s for s in frames if f'pc={a:016x}..{b:016x}' in s]
    print(line)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
code={}
for a,b in [(0x537831d,0x537832a),(0x5378356,0x537835e),(0x5378541,0x53785b0),
            (0x53785d0,0x537860a),(0x5378653,0x53786af),(0x537890a,0x5378939),
            (0x4dca560,0x4dca5dc),(0x4dca669,0x4dca6e2),(0x4da5820,0x4da5847),
            (0x4da58b9,0x4da58c5),(0x4da58ee,0x4da591f)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
        code[i.address]=i
    if not (i.address+i.size==b):
        raise AssertionError()
H=1<<63
M=2*H-1
def follow(fields,pc,mutation=0):
    r=dict(rsp=30000,r13=0,r14=0,r12=0,r15=0,rbx=0)
    mem={**fields,30256:0,30264:24}
    def name(o):
        return i.reg_name(o.reg).replace('e','r',1)
    def addr(o):
        return r[i.reg_name(o.mem.base)]+o.mem.disp
    def read(o):
        if o.type==2:return o.imm&M
        return (r[name(o)] if o.type==1 else mem[addr(o)])&((1<<(8*o.size))-1)
    def write(o,x):
        if o.type==1:r[name(o)]=x&((1<<(8*o.size))-1)
        else:mem[addr(o)]=x
    for _ in range(400):
        if pc==0x53787e0:return 0
        if pc in (0x53785b0,0x53786af,0x5378939):return r['r13']
        i=code[pc]
        op=i.mnemonic
        if pc==mutation:op='jbe'
        pc+=i.size
        if op=='nop':continue
        u,v,w=(i.operands+[None]*3)[:3]
        if op in ('call','push'):
            r['rsp']-=8
            mem[r['rsp']]=pc if op=='call' else read(u)
            if op=='call':pc=read(u)
        elif op in ('pop','ret'):
            x=mem.pop(r['rsp'])
            r['rsp']+=8
            if op=='ret':pc=x
            else:write(u,x)
        elif op in ('mov','movabs'):write(u,read(v))
        elif op=='lea':write(u,addr(v))
        elif op=='imul':write(u,read(v)*read(w))
        elif op=='xor':write(u,0)
        elif op=='shr':write(u,read(u)>>read(v))
        elif op=='neg':
            overflow=read(u)==H
            write(u,-read(u))
        elif op in ('cmp','test'):
            x,y=read(u),read(v)
            if op=='test':x,y=x&y,0
            eq,lt=x==y,x<y
        elif op=='cmovae':
            if not lt:write(u,read(v))
        elif op in ('inc','dec','sub','add'):
            x=read(u)
            y=read(v) if v else 1
            z=x+y if op in ('inc','add') else x-y
            write(u,z)
            eq,lt=read(u)==0,z<0
        elif op=='jmp':pc=read(u)
        elif op=='jo':
            if overflow:pc=read(u)
        elif op.startswith('j'):
            if dict(je=eq,jne=not eq,jb=lt,jbe=lt or eq,jae=not lt,ja=not lt and not eq)[op]:pc=read(u)
        else:raise ValueError(i)
    raise ValueError('loop')
cases=[{24:c,32:64,40:h,48:n} for c in range(1,17) for h in range(c) for n in range(c+1)]
for depth in range(4):
    for at in range(depth+2):
        m={24:H,32:64,40:depth}
        for j in range(depth+1):
            n=64+j*3200
            m[n+0xbba]=int(at==j)
            m[n+0xbc0]=n+3200
        cases.append(m)
rust=list(map(int,sp.check_output([sys.argv[1]]).split()))
if not (len(rust)==len(cases)):
    raise AssertionError()
hits=bad=0
for j,(m,r) in enumerate(zip(cases,rust)):
    first=follow(m,0x5378541)
    if not (first==r):
        raise AssertionError((j,m,r,first))
    if first:
        hits+=1
        if not (follow(m,0x537890a)==r):
            raise AssertionError()
        if m[24]!=H and m[24]-m[40]==m[48] and m[48]>1:
            # jb -> jbe produces index == length and takes the bounds failure.
            try:follow(m,0x537890a,0x4dca59f)
            except KeyError as e:
                if not (e.args==(0x4da592d,)):
                    raise AssertionError()
                bad+=1
    print(j,r)
if not (bad==120):
    raise AssertionError()
print('read',len(cases),'occupied',hits,'bounds failures after jb->jbe',bad)
