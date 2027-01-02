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
for a,b in [(0x5378220,0x537aa59),(0x4d3bbe0,0x4d3c990),(0x4d3caa0,0x4d3cb24)]:
    line, = [s for s in frames if f'pc={a:016x}..{b:016x}' in s]
    print(line)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(0x53786c0,0x5378767),(0x53787be,0x53787d2),(0x537890a,0x537892c),
            (0x4d3bbe0,0x4d3bc2e),(0x4d3c1d7,0x4d3c1e5),(0x4d3c4b5,0x4d3c4cd),
            (0x4d3caa0,0x4d3cb24)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
        code[i.address]=i
    if not (i.address+i.size==b):
        raise AssertionError()
for pos,n in [(0x91310c+75*4,4),(0x9132d0,24)]:
    print(hex(pos),data[pos:pos+n].hex())
H=1<<63
M=2*H-1
seen=set()
def project(image,query,mutate=0):
    regs=dict(r13=0,rsp=20000,rax=0)
    stack={}
    calls=[]
    mem=image+bytes(20008-len(image))+query
    def reg(r):
        return {'al':'rax','cl':'rcx','dl':'rdx','eax':'rax','edx':'rdx',
                'r13d':'r13'}.get(r,r)
    def addr(o):
        m=o.mem
        return (regs[i.reg_name(m.base)]+(regs[i.reg_name(m.index)]*m.scale if m.index else 0)+m.disp)&M
    def read(o):
        if o.type==1:
            return regs[reg(i.reg_name(o.reg))]&((1<<(8*o.size))-1)
        if o.type==2:
            return o.imm&M
        pos=addr(o)
        buf=data if pos>=0x900000 else mem
        if not (pos+o.size<=len(buf)):
            raise AssertionError()
        return int.from_bytes(buf[pos:pos+o.size],'little')
    def put(o,value):
        regs[reg(i.reg_name(o.reg))]=value&((1<<(o.size*8))-1)
    pc=0x53786c0
    for _ in range(3000):
        if pc==0x537890a:
            return regs['rbx']-240,calls
        if pc==0x53787e0:
            return -1,calls
        if pc==0x4e02ca0:
            # Only the empty queue vs empty tree fixture reaches this edge.
            if not (mem[regs['rdi']:regs['rdi']+32]==bytes(32)):
                raise AssertionError()
            if not (mem[regs['rsi']:regs['rsi']+32]==struct.pack('<4Q',H,0,0,0)):
                raise AssertionError()
            regs['rax']=0
            pc=0x5378722
            continue
        seen.add(pc)
        i=code[pc]
        op=i.mnemonic
        if pc==mutate:
            op={'je':'jne','jne':'je','setl':'setg'}[op]
        pc+=i.size
        regs['rip']=pc
        if op=='ret':
            pc=stack[regs['rsp']]
            regs['rsp']+=8
            continue
        if op=='nop':
            continue
        u,*rest=i.operands or [None]
        if rest:
            v=rest[0]
        if op=='call':
            if i.address==0x53787cd:
                if not (read(u)==0x57fa7e0 and regs['rsi']==20008):
                    raise AssertionError()
                return -regs['rdi'],calls
            if i.address==0x4d3cb0a:
                if not (addr(u)==0x64dfb50 and regs['rdx']==20):
                    raise AssertionError()
                a,b=[mem[regs[r]:regs[r]+20] for r in ('rdi','rsi')]
                regs['rax']=((a>b)-(a<b))&M
                continue
            if not (read(u)==0x4d3bbe0 and regs['rdi']==20008):
                raise AssertionError()
            regs['rsp']-=8
            stack[regs['rsp']]=pc
            pc=read(u)
        elif op=='push':
            regs['rsp']-=8
            stack[regs['rsp']]=read(u)
        elif op=='pop':
            put(u,stack[regs['rsp']])
            regs['rsp']+=8
        elif op in ('mov','movzx','movabs'):
            put(u,read(v))
        elif op=='movsxd':
            put(u,(read(v)^2**31)-2**31)
        elif op=='lea':
            put(u,addr(v))
        elif op=='imul':
            put(u,read(v)*read(rest[1]))
        elif op=='inc':
            put(u,read(u)+1)
        elif op in ('sub','cmp','add','test','xor'):
            x,y=read(u),read(v)
            if op=='test':
                x,y=x&y,0
            if op not in ('cmp','test'):
                put(u,{'sub':x-y,'add':x+y,'xor':x^y}[op])
        elif op=='cdqe':
            regs['rax']=((regs['rax']&0xffffffff)^2**31)-2**31
        elif op in ('cmovb','cmovbe'):
            if x<y or (op=='cmovbe' and x==y):
                put(u,read(v))
        elif op.startswith('set'):
            a,b=(x&M)^H,(y&M)^H
            put(u,int({'setl':a<b,'setg':a>b,'sets':a<H}[op]))
        elif op.startswith('j'):
            if {'jmp':True,'je':x==y,'jne':x!=y,'jb':x<y,'ja':x>y,'jae':x>=y}[op]:
                pc=read(u)
                if pc==0x4d3c4b5:
                    calls.append(regs['rsi'])
        else:
            raise ValueError(op)
    raise ValueError('cycle')

def record(k,v,tree):
    w=H+1+k if k!=2 else H if tree else 0
    return struct.pack('<QQ',95,w)+(bytes([v])*20 if k!=2 else bytes(20))+bytes(4)

cases=[]
def case(scenario,query,root,children=None,error=None):
    image=bytearray(16384)
    keys={}
    def fill(base,items):
        struct.pack_into('<H',image,base+0xd1a,len(items))
        for j,item in enumerate(items):
            pos=base+0x2c0+240*j
            if isinstance(item,tuple):
                image[pos:pos+40]=record(*item,True)
                keys[pos]=item
            else:
                struct.pack_into('<Q',image,pos,item)
    struct.pack_into('<QQQ',image,240,H,512,int(children is not None))
    fill(512,root)
    for j,child in enumerate(children or []):
        pos=4096+j*4096
        fill(pos,child)
        struct.pack_into('<Q',image,512+0xd20+8*j,pos)
    if scenario==4:
        struct.pack_into('<Q',image,248,0)
    if scenario==5:
        struct.pack_into('<Q',image,240,1)
    if scenario==6:
        struct.pack_into('<Q',image,248,M)
    if scenario==7:
        keys.clear()
    if scenario==8:
        struct.pack_into('<H',image,512+0xd1a,12)
    if scenario==9:
        struct.pack_into('<QQ',image,512+0xd20,512,512)
        struct.pack_into('<Q',image,256,M)
    k,v=query
    payload=record(k,v,False)
    answer=project(image,payload) if error is None else error
    request=bytes([k,v,len(keys),scenario])+image+b''.join(struct.pack('<HBB',p,*t) for p,t in keys.items())
    cases.append((scenario,request,answer,image,payload))

values=[(0,0),(0,127),(0,255),(1,0),(1,1),(2,0),(3,0),(4,0),(5,0),(5,1)]
for q in values:
    for key in values:
        case(0,q,[key])
    for tag in [0,19,20,94,96,97,132,H+19,H+20,M]:
        case(1,q,[tag,q])
    for n in range(12):
        case(2,q,[94]*n+([q] if n<11 else []))
for v in range(0,256,5):
    case(3,(0,v),[(0,80),(0,160)], [[(0,x)] for x in (40,120,200)])
case(3,(0,1),[],[[(0,1)]])
for s in (4,5):
    case(s,(0,0),[])
for s in (6,7,8,9):
    case(s,(0,0),[(0,0)] if s!=9 else [],[] if s==9 else None,
         (-1216,[1216]) if s==7 else (-2,[]))
lines=sp.check_output([sys.argv[1]],input=b''.join(c[1] for c in cases)).decode().splitlines()
for j,((s,_,(result,calls),_,_),line) in enumerate(zip(cases,lines,strict=True)):
    if not (line==f'{s} {result} {calls}'):
        raise AssertionError((j,line,result,calls))
    print(j,line)
for site in [0x5378735,0x537873c,0x4d3bc06]:
    changed=sum(project(image,q,site)!=answer for s,_,answer,image,q in cases if s<4)
    if not (changed):
        raise AssertionError()
    print('mutation',hex(site),changed)
print('cases',len(cases),'static',len(cases)-4,'guard',4,'visited',len(seen))
