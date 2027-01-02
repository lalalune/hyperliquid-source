"""Static operand evaluation only. No node code loaded as executable."""
import hashlib
# Adapted from sibling MIT tag95-records and tag95-native fixtures.
import runpy
from pathlib import Path
import struct
import subprocess as sp
import sys
from collections import Counter
import capstone as cs

here = Path(__file__).resolve().parent
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = 'artifacts/node/115/hl-node'
data = Path(node).read_bytes()
if not (sha(data) == digest):
    raise AssertionError()
start, end = 0x4e5c5a0, 0x4e5cc94
target = data[start-4096:end-4096]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
mask = 2**64-1

def decode(blob, show=False):
    code = {}
    for i in md.disasm(blob,start):
        if show:
            print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        args = []
        for o in i.operands:
            if o.type == 1:
                r = i.reg_name(o.reg)
                if r.startswith('e'):
                    r = 'r'+r[1:]
                elif r=='bp': r='rbp'
                elif r in ('al','ax','cx','cl'):
                    r = 'rax' if r[0]=='a' else 'rcx'
                elif r.startswith('r') and r[-1] in 'dw':
                    r = r[:-1]
                args.append(r)
            elif o.type == 2:
                args.append(o.imm & mask)
            else:
                m = o.mem
                args.append((i.reg_name(m.base),i.reg_name(m.index),m.scale,m.disp,o.size))
        code[i.address] = i.mnemonic,args,i.address+i.size,i.operands[0].size if args else 0
    if not (i.address+i.size == end):
        raise AssertionError()
    return code

def decide(code,a,b,image,seen):
    stack = 1<<30
    regs = dict(rsp=stack,rdi=stack+16,rsi=stack+88,rbx=0,rbp=0,r12=0,r13=0,r14=0,r15=0)
    mem = {stack+16+8*j:v for j,v in enumerate((*a,*b))}
    def address(t):
        base,index,scale,disp,_ = t
        return ((regs[base] if base else 0)+(regs[index]*scale if index else 0)+disp)&mask
    def get(t):
        if isinstance(t,int):
            return t
        if isinstance(t,str):
            return regs[t]
        off = address(t)
        if off >= stack-128:
            if not (t[-1]==8):
                raise AssertionError()
            return mem[off]
        if not (0 < off and off+t[-1] <= len(image)):
            raise AssertionError()
        return int.from_bytes(image[off:off+t[-1]],'little')
    def put(t,v):
        if isinstance(t,str):
            regs[t] = v
        else:
            if not (t[0]=='rsp' and t[-1]==8):
                raise AssertionError()
            mem[address(t)] = v
    pc = start
    for _ in range(100000):
        seen.add(pc)
        site = pc
        op,args,pc,width = code[pc]
        regs['rip'] = pc
        if op=='cdqe':
            regs['rax'] = (regs['rax'] ^ (1<<31)) - (1<<31) & mask
            continue
        if op == 'ret':
            if not (regs['rsp']==stack):
                raise AssertionError()
            return regs['rax']&255
        if op=='call':
            if address(args[0])==0x64dfb50:
                i,j,n = regs['rdi'],regs['rsi'],regs['rdx']
                if not (n==20 and 0<i<=len(image)-n and 0<j<=len(image)-n):
                    raise AssertionError()
                left,right = image[i:i+n],image[j:j+n]
                regs['rax'] = ((left>right)-(left<right)) & 0xffffffff
                continue
            if not (address(args[0])==0x64df830):
                raise AssertionError()
            return site
        if 'nop' in op or op=='xchg':
            continue
        u = args[0]
        if len(args)>1:
            v = args[1]
        limit = (1<<(8*width))-1
        if op in ('mov','movzx'):
            put(u,get(v))
        elif op=='lea':
            put(u,address(v))
        elif op=='push':
            regs['rsp'] -= 8
            mem[regs['rsp']] = get(u)
        elif op=='pop':
            put(u,mem[regs['rsp']])
            regs['rsp'] += 8
        elif op=='cmp':
            x,y = get(u)&limit,get(v)&limit
        elif op=='test':
            x,y = get(u)&get(v)&limit,0
        elif op=="xor" and u==v:
            x,y = 0,0
            put(u,0)
        elif op in ('add','sub','and','or','xor','inc','dec'):
            z = 1 if len(args)==1 else get(v)
            w = get(u)
            x,y = {'add':w+z,'inc':w+1,'sub':w-z,'dec':w-1,
                   'and':w&z,'or':w|z,'xor':w^z}[op]&limit,0
            put(u,x)
        elif op=='neg':
            x,y = 0,get(u)&limit
            put(u,(-y)&limit)
        elif op=='sbb':
            x,y = (get(u)-get(v)-int(x<y))&limit,0
            put(u,x)
        elif op.startswith('set'):
            put(u,int({'setbe':x<=y,'setns':not (x>>63),'seta':x>y,'setne':x!=y,'sets':x>>63,'setg':0<x<1<<63}[op]))
        elif op.startswith('j'):
            if {'jmp':True,'je':x==y,'jne':x!=y,'jae':x>=y,'jb':x<y}[op]:
                pc = u
        else:
            raise ValueError(op)
    raise ValueError('cycle')

def items(n):
    return [i.to_bytes(2,'big')+bytes([i%256])*18+struct.pack('<Q',i**5) for i in range(n)]

def store(image,kind,rows):
    n = len(rows)
    head = n//2 if kind==2 else 0
    packet = struct.pack('<HBB',n,kind,head)+b''.join(rows)
    if kind!=1:
        base = len(image)
        for row in rows[n-head:]+rows[:n-head]:
            image.extend(row[:20]+bytes([kind])*4+row[20:])
        return (n,base,head,n),packet
    stream = iter(rows)
    def tree(depth,parent=0,slot=0):
        node = len(image)
        image.extend(bytes(416))
        width = n if n<=11 else 5
        struct.pack_into('<Q',image,node,parent)
        struct.pack_into('<HH',image,node+316,slot,width)
        for j in range(width+1):
            if depth:
                link = tree(depth-1,node,j)
                struct.pack_into('<Q',image,node+320+8*j,link)
            if j<width:
                row = next(stream)
                struct.pack_into('<8s',image,node+8+j*8,row[20:])
                struct.pack_into('<20s',image,node+96+j*20,row[:20])
        return node
    depth = {35:1,215:2}.get(n,0)
    root = tree(depth) if n else 0
    if not (next(stream,None) is None):
        raise AssertionError()
    return (1<<63,root,depth,n),packet

def cases():
    for n in (0,1,5,11,35,215):
        a = items(n)
        for x in range(3):
            for y in range(3):
                yield x,y,a,a
                yield x,y,a,items(int(n==0))
                if not n:
                    continue
                if y!=1 and n>1:
                    yield x,y,a,a[1:]+a[:1]
                    yield x,y,a,[a[0]]*n
                for j in sorted({0,n//2,n-1}):
                    for k in (range(28) if n==1 else (2,19,20,27)):
                        b = a.copy()
                        changed = bytearray(b[j])
                        changed[k] ^= 128
                        b[j] = bytes(changed)
                        yield x,y,a,b

def states(h):
    cap,base,head,n = h
    if cap==1<<63:
        half = (int(bool(base)),0,base,head)
        return half+half+(n,)
    return (2,base+head*32,base+cap*32,base,base+head*32,0,0,0,n)

def extra():
    for x in range(3):
        for y in range(3):
            for n,m in [(1,5),(5,11),(11,35),(35,215)]:
                yield x,y,items(n),items(m)
                yield x,y,items(m),items(n)
            for j in range(20):
                b = [bytes(j)+b'\x01'+bytes(19-j)+bytes(8)]
                yield x,y,[bytes(20)+bytes([255])*8],b
            for v in [0,1,255,256,(1<<63)-1,1<<63,mask]:
                for w in [0,1,255,256,(1<<63)-1,1<<63,mask]:
                    yield x,y,[bytes(20)+struct.pack('<Q',v)],[bytes(20)+struct.pack('<Q',w)]

tmp = Path(sys.argv[1]).parent
header = runpy.run_path(str(here.parent/'tag95-order-cursors/check.py'))
section,_,raw = header['symbol']('5order')
if not (len(raw)==1699 and len(target)==1780):
    raise AssertionError()
print('extent-mismatch',len(target),len(raw),sha(raw),raw.hex())
for line in header['lines']('objdump','-r','-j',section,sys.argv[1]):
    if 'R_X86' in line:
        print(line)
print(digest,cs.__version__,sha(target))
for opt,needle in [('-wf',f'pc={start:016x}..{end:016x}'),('-Wr','00000000064dfb50 ')]:
    row, = [r for r in sp.check_output(['readelf',opt,node],text=True).splitlines() if needle in r]
    if opt=='-Wr':
        if not ('memcmp@GLIBC_2.2.5' in row):
            raise AssertionError()
    print(row)
site = 0x4e02e2d
call = next(md.disasm(data[site-4096:site-4091],site))
if not (call.mnemonic=='call' and call.operands[0].imm==start):
    raise AssertionError()
print(hex(site),call.bytes.hex(),call.op_str)
code = decode(target,True)
source,expected = bytearray(),bytearray()
seen,stats = set(),Counter()
for x,y,a,b in [*cases(),*extra()]:
    image = bytearray(512)
    left,pa = store(image,x,a)
    right,pb = store(image,y,b)
    l,r = states(left),states(right)
    live = tuple(t[:5] if t[0]==2 else t for t in (l,r))
    for caller in (header['t'],header['c']):
        args,_ = header['evaluate'](caller,header['start'],left+right,0,set())
        if not (args==live):
            raise AssertionError()
    l,r = (words+(0,)*(9-len(words)) for words in args)
    result = decide(code,l,r,image,seen)
    if not (result in (0,1,255)):
        raise AssertionError()
    def poison(t):
        return (*t[:5],mask,mask,mask,t[8]^mask) if t[0]==2 else t
    if not (result==decide(code,poison(l),poison(r),image,set())):
        raise AssertionError()
    source.extend(pa+pb)
    expected.append(result)
    stats[x,y,result]+=1
for name in ('runa','runb','modela','modelb'):
    actual = sp.check_output([tmp/name],input=source)
    if not (len(actual)==len(expected)):
        raise AssertionError()
    if not (actual==expected):
        raise AssertionError(next((j,x,y) for j,(x,y) in enumerate(zip(actual,expected)) if x!=y))
    print(name,len(actual),sha(source),sha(actual),Counter(actual))
print(stats)
ref = runpy.run_path(str(here.parent/'tag95-records/replay.py'))
def trials(c):
    return [decide(c,a,b,image,seen if c is code else set()) for a,b,image in ref['fixtures']()]
baseline = trials(code)
print('depth and error traces',len(baseline),Counter(map(hex,baseline)),len(seen),len(code))
for pos in [0x4e5c60b,0x4e5cae4,0x4e5cb51,0x4e5cba9]:
    bad = bytearray(target)
    bad[pos-start] ^= 1 if pos!=0x4e5cba9 else 0x30
    deviating = trials(decode(bad))
    n = sum(a!=b for a,b in zip(baseline,deviating))
    if not (n):
        raise AssertionError()
    print('detected',hex(pos),n)
