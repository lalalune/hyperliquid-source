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
for a,b in [(0x5378220,0x537aa59),(0x57fa7e0,0x57fa991),(0x57d5580,0x57d63f0),(0x5820060,0x58200e4)]:
    line, = [s for s in frames if f'pc={a:016x}..{b:016x}' in s]
    print(line)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(0x53787be,0x53787e0),(0x57fa7e0,0x57fa991),(0x57d5580,0x57d55ce),
            (0x57d5b32,0x57d5b40),(0x57d5eea,0x57d5f0b),(0x5820060,0x58200e4)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
        code[i.address]=i
    if not (i.address+i.size==b):
        raise AssertionError()
for pos,n in [(0x935244+75*4,4),(0x935b84,24)]:
    print(hex(pos),data[pos:pos+n].hex())
H=1<<63
M=2*H-1
seen=set()
def project(image,query,mutate=0):
    regs=dict(rcx=0,r13=0,rsp=20000,rax=0,rbx=0,r14=0,r15=0,r12=0,rbp=0)
    stack={}
    calls=[]
    mem=image+bytes(20008-len(image))+query
    def reg(r):
        return {'al':'rax','cl':'rcx','dl':'rdx','eax':'rax','edx':'rdx',
                'r13d':'r13','r12d':'r12','ecx':'rcx'}.get(r,r)
    def addr(o):
        m=o.mem
        return (regs[i.reg_name(m.base)]+(regs[i.reg_name(m.index)]*m.scale if m.index else 0)+m.disp)&M
    def read(o):
        if o.type==1:
            return regs[reg(i.reg_name(o.reg))]&((1<<(8*o.size))-1)
        if o.type==2:
            return o.imm&M
        pos=addr(o)
        if pos in stack: return stack[pos]
        buf=data if pos>=0x900000 else mem
        if not (pos+o.size<=len(buf)):
            raise AssertionError()
        return int.from_bytes(buf[pos:pos+o.size],'little')
    def put(o,value):
        if o.type==3:
            stack[addr(o)]=value
            return
        regs[reg(i.reg_name(o.reg))]=value&((1<<(o.size*8))-1)
    pc=0x53787be
    for _ in range(3000):
        if pc in (0x537890a,0x53787e0):
            return (regs['rax'],regs['rdx'],int(pc==0x537890a)),calls
        if pc==0x4e02ca0:
            if not (mem[regs['rsi']:regs['rsi']+32]==bytes(32)):
                raise AssertionError()
            if not (mem[regs['rdi']:regs['rdi']+32]==struct.pack('<4Q',H,0,0,0)):
                raise AssertionError()
            regs['rax']=0
            pc=stack.pop(regs['rsp'])
            regs['rsp']+=8
            continue
        seen.add(pc)
        i=code[pc]
        op=i.mnemonic
        if pc==mutate:
            op={'je':'jne','jne':'je','setl':'setg','cmove':'cmovne','jbe':'jb'}[op]
        pc+=i.size
        regs['rip']=pc
        if op=='ret':
            pc=stack.pop(regs['rsp'])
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
                if not (regs["rdi"]==240):
                    raise AssertionError()
            if i.address==0x58200ca:
                if not (addr(u)==0x64dfb50 and regs['rdx']==20):
                    raise AssertionError()
                a,b=[mem[regs[r]:regs[r]+20] for r in ('rdi','rsi')]
                regs['rax']=((a>b)-(a<b))&M
                continue
            if i.address!=0x53787cd:
                if not (read(u)==0x57d5580 and regs['rdi']==20008):
                    raise AssertionError()
                calls.append(regs['rsi'])
            regs['rsp']-=8
            stack[regs['rsp']]=pc
            pc=read(u)
        elif op=='push':
            regs['rsp']-=8
            stack[regs['rsp']]=read(u)
        elif op=='pop':
            put(u,stack.pop(regs['rsp']))
            regs['rsp']+=8
        elif op in ('mov','movzx','movabs'):
            put(u,read(v))
        elif op=='movsxd':
            put(u,(read(v)^2**31)-2**31)
        elif op=='lea':
            put(u,addr(v))
        elif op=='imul':
            put(u,read(v)*read(rest[1]))
        elif op=='shr':
            put(u,read(u)>>read(v))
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
        elif op in ('cmove','cmovne','cmovae'):
            if {'cmove':x==y,'cmovne':x!=y,'cmovae':x>=y}[op]: put(u,read(v))
        elif op in ('cmovb','cmovbe'):
            if x<y or (op=='cmovbe' and x==y):
                put(u,read(v))
        elif op.startswith('set'):
            a,b=(x&M)^H,(y&M)^H
            put(u,int({'setl':a<b,'setg':a>b,'sets':a<H,'sete':x==y,'setne':x!=y}[op]))
        elif op.startswith('j'):
            if {'jmp':True,'je':x==y,'jne':x!=y,'jbe':x<=y,'jb':x<y,'ja':x>y,'jae':x>=y}[op]:
                pc=read(u)
        else:
            raise ValueError(op)
    raise ValueError('cycle')

def record(k,v,tree):
    w=H+1+k if k!=2 else H if tree else 0
    return struct.pack('<QQ',95,w)+(bytes([v])*20 if k!=2 else bytes(20))+bytes(4)

import json
out=Path(sys.argv[1])
obj=out/'a.o'
sec='.text.lookup'
base,end=0x57fa7e0,0x57fa991
target=data[base-4096:end-4096]
sp.check_call(['objcopy','-O','binary','-j',sec,obj,out/'body'])
raw=(out/'body').read_bytes()
sym,=[s for s in sp.check_output(['objdump','-t',obj],text=True).splitlines() if s.endswith(' lookup')]
print(sym)
if not (int(sym.split()[4],16)==len(raw)==len(target)==433 and int(sym.split()[0],16)==0):
    raise AssertionError()
rows=[s.split() for s in sp.check_output(['objdump','-r','-j',sec,obj],text=True).splitlines() if 'R_X86' in s]
placed=bytearray(raw)
rel=[]
for (offset,kind,name),pos in zip(rows,[67,202,238,347,384],strict=True):
    print(offset,kind,name)
    if not (int(offset,16)==pos and kind=='R_X86_64_PLT32' and 'queue7compare' in name):
        raise AssertionError()
    if not (name.endswith('-0x0000000000000004') and raw[pos:pos+4]==bytes(4)):
        raise AssertionError()
    call=code[base+pos-1]
    if not (call.mnemonic=='call' and call.operands[0].imm==0x57d5580):
        raise AssertionError()
    struct.pack_into('<i',placed,pos,0x57d5580-base-pos-4)
    rel.append(dict(offset=pos,type=kind,symbol=name.split('-')[0],destination=0x57d5580,addend=-4))
diff=[j for j,(x,y) in enumerate(zip(raw,target,strict=True)) if x!=y]
if not (placed==target and len(diff)==20):
    raise AssertionError()
print('compiler',raw.hex(),'target',target.hex(),'raw 413/433 placed 433/433')
for pos in [0,432,*[r['offset'] for r in rel]]:
    bad=placed.copy()
    bad[pos]^=1
    if not (bad!=target):
        raise AssertionError()
    print('detected flip',pos)
def sha(b):
    return hashlib.sha256(b).hexdigest()
candidate=dict(component='l1-shared',dependency=None,target='node115',target_sha256=digest,
    start=base,end=end,size=len(raw),section=sec,label='lookup',offset=0,
    inputs={f.name:sha(f.read_bytes()) for f in sorted(out.glob('*.rs'))},
    source_sha256=sha(raw),compiler_hex=raw.hex(),raw_equal=False,raw_differences=diff,
    raw_matching=len(raw)-len(diff),relocations=rel,placed_sha256=sha(placed),
    placed_matching=len(raw))
(out/'candidate.json').write_text(json.dumps(candidate,indent=2)+'\n')
for name,b in [('compiler',raw),('placed',placed)]:
    (out/(name+'.hex')).write_text(b.hex()+'\n')

values=[(0,0),(0,127),(0,255),(1,0),(1,1),(2,0),(3,0),(4,0),(5,0),(5,1)]
cases=[]
def add(cap,head,keys):
    image=bytearray(512+cap*304)
    struct.pack_into('<4Q',image,240,cap,512,head,len(keys))
    for j,k in enumerate(keys):
        pos=512+(head+j)%cap*304
        if k<10:
            image[pos:pos+40]=record(*values[k],True)
        else:
            struct.pack_into('<Q',image,pos,[94,96,0,M][k-10])
    for v,item in enumerate(values):
        req=' '.join(map(str,[cap,head,v,*keys]))
        query=record(*item,False)
        result,calls=project(image,query)
        cases.append((req,result,calls,image,query))
add(0,0,[])
for n in range(1,11):
    for head in range(n):
        add(n,head,list(range(n)))
        add(n,head,[5]*n)
        add(n,head,list(range(n-1)))
for head in range(15):
    add(15,head,[13,10,*range(10),11,12])
    add(15,head,[0,2,4,6,8])
lines=sp.check_output([out/'probe'],input=''.join(c[0]+'\n' for c in cases),text=True).splitlines()
for j,((req,result,calls,_,_),line) in enumerate(zip(cases,lines,strict=True)):
    if not (tuple(map(int,line.split()))==result):
        raise AssertionError((j,req,result,calls,line))
    print(j,line,calls)
for site in [0x53787d5,0x57fa8b0,0x57fa941,0x57d55a6]:
    changed=sum(project(image,q,site)[0]!=answer for _,answer,_,image,q in cases)
    if not (changed):
        raise AssertionError()
    print('mutation',hex(site),changed)
print('cases',len(cases),'hit',sum(c[1][2] for c in cases),'visited',len(seen))
