"""Static operand evaluation only. No node code loaded as executable."""
import hashlib
import json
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
start, end = 0x4e55ff0, 0x4e56693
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
                elif r in ('al','ax','cx'):
                    r = 'rax' if r[0]=='a' else 'rcx'
                elif r.startswith('r') and r[-1] in 'dw':
                    r = r[:-1]
                args.append(r)
            elif o.type == 2:
                args.append(o.imm & mask)
            else:
                m = o.mem
                args.append((i.reg_name(m.base),i.reg_name(m.index),m.scale,m.disp,o.size))
        code[i.address] = i.mnemonic,args,i.address+i.size
    if not (i.address+i.size == end):
        raise AssertionError()
    return code

def decide(code,a,b,image,seen):
    stack = 1<<30
    regs = dict(rsp=stack,rdi=stack+16,rsi=stack+88,rbx=0,rbp=0,r12=0,r13=0,r14=0,r15=0)
    mem = {stack+16+8*j:v for j,v in enumerate((*a,*b))}
    def address(t):
        base,index,scale,disp,_ = t
        return (regs[base]+(regs[index]*scale if index else 0)+disp)&mask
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
        op,args,pc = code[pc]
        regs['rip'] = pc
        if op == 'ret':
            if not (regs['rsp']==stack):
                raise AssertionError()
            return regs['rax']&255
        if op=='call':
            if not (address(args[0])==0x64df830):
                raise AssertionError()
            return site
        if 'nop' in op or op=='xchg':
            continue
        u = args[0]
        if len(args)>1:
            v = args[1]
        if op in ('mov','movzx','movdqu','movd'):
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
            x,y = get(u),get(v)
        elif op=='test':
            x,y = get(u)&get(v),0
        elif op=="xor" and u==v:
            x,y = 0,0
            put(u,0)
        elif op in ('add','sub','and','or','xor','inc','dec'):
            z = 1 if len(args)==1 else get(v)
            w = get(u)
            x,y = {'add':w+z,'inc':w+1,'sub':w-z,'dec':w-1,
                   'and':w&z,'or':w|z,'xor':w^z}[op]&mask,0
            put(u,x)
        elif op=='pcmpeqb':
            diff = get(u)^get(v)
            put(u,sum(255<<k for k in range(0,128,8) if not (diff>>k)&255))
        elif op=='pand':
            put(u,get(u)&get(v))
        elif op=='pmovmskb':
            put(u,sum(((get(v)>>(8*j+7))&1)<<j for j in range(16)))
        elif op=='sete':
            put(u,int(x==y))
        elif op.startswith('j'):
            if {'jmp':True,'je':x==y,'jne':x!=y,'jae':x>=y,'jb':x<y}[op]:
                pc = u
        else:
            raise ValueError(op)
    raise ValueError('cycle')

def fixtures():
    # Tree with a root separator, two chains and two leaves.
    for depth in (0,1,2,7,8,9,16):
        image = bytearray(2048+1024*depth)
        def store(offset,value,n=8):
            image[offset:offset+n] = value.to_bytes(n,'little')
        root = 1024
        locations = []
        def node(base,count):
            store(base+318,count,2)
            return [(base+96+20*i,base+8+8*i) for i in range(count)]
        if depth:
            middle = node(root,1)
            leaves = []
            for side in (0,1):
                parent = root
                for j in range(depth):
                    child = 1536+512*(j+side*depth)
                    slot = side if j==0 else 0
                    store(parent+320+8*slot,child)
                    store(child,parent)
                    store(child+316,slot,2)
                    parent = child
                leaves.append(node(parent,2))
            locations = leaves[0]+middle+leaves[1]
        else:
            locations = node(root,5)
        for j,(k,v) in enumerate(locations):
            key = bytes(range(j+1,j+21))
            word = mask-37*j
            image[k:k+20] = key
            store(v,word)
            for off in (32+j*32,256+((j+3)%5)*32):
                image[off:off+20] = key
                store(off+20,off,4)
                store(off+24,word)
        tree = (1,0,root,depth,1,0,root,depth,5)
        linear = (2,32,192,32,32,0,192,32,mask)
        split = (2,352,416,256,352,0,416,256,0)
        empty = (0,)*9
        shorter = (2,32,160,32,32,0,160,32,4)
        invalid = (*tree[:8],6)
        for a in (linear,split,tree,empty,shorter,invalid,(*empty[:8],1)):
            for b in (linear,split,tree,empty,shorter,invalid,(*empty[:8],1)):
                yield a,b,image
        for j,(k,v) in enumerate(locations):
            for off in [*range(k,k+20),*range(v,v+8)]:
                image[off] ^= 128
                yield tree,split,image
                yield linear,tree,image
                image[off] ^= 128
        for j in range(9):
            poison = list(split)
            poison[j] ^= mask
            if j in (5,6,7,8):
                yield poison,tree,image
                yield tree,poison,image
        yield (2,32,224,32,32,0,0,0,0),invalid,image
        store((leaves[0][0][0]-96 if depth else root)+318,0,2)
        yield tree,linear,image
        yield linear,tree,image
        store((leaves[0][0][0]-96 if depth else root)+318,2 if depth else 5,2)
        # Additional final peek after the left stops at a leaf boundary.
        yield (2,32,96,32,32,0,0,0,0),tree,image

def verify(tmp):
    print(digest,cs.__version__)
    frames = sp.check_output(['readelf','-wf',node],text=True)
    for span in ('4e079e0..0000000004e07b6f','4e55ff0..0000000004e56693'):
        line, = [s for s in frames.splitlines() if 'pc=000000000'+span in s]
        print(line)
    site = 0x4e07b61
    call = next(md.disasm(data[site-4096:site-4096+5],site))
    if not (call.mnemonic=='call' and call.operands[0].imm==start):
        raise AssertionError()
    print(hex(site),call.bytes.hex(),call.op_str)
    code = decode(target,True)
    raw = tmp/'source'
    sp.run(['objcopy','--dump-section',f'.text.compare={raw}',tmp/'a.o'],check=True)
    source = raw.read_bytes()
    print(json.dumps(dict(label='compare',component='l1-shared',dependency=None,
          va=hex(start),node=digest,target_length=len(target),target_sha256=sha(target),
          source_length=len(source),source_sha256=sha(source),offset=0,
          raw_equal=source==target,mode='extent-mismatch')))
    print('compiler hex',source.hex())
    seen,rows,expected = set(),bytearray(),[]
    for a,b,image in fixtures():
        rows.extend(struct.pack('<19Q',len(image),*a,*b)+image)
        expected.append(decide(code,a,b,image,seen))
    actual = list(map(int,sp.check_output([tmp/'probe'],input=rows).split()))
    if not (len(expected)==len(actual)):
        raise AssertionError()
    for j,(x,y) in enumerate(zip(expected,actual)):
        if not (x==y):
            raise AssertionError((j,x,y))
    print('fixture hash',sha(rows),'results',len(actual),Counter(map(hex,actual)))
    print('visited',len(seen),'of',len(code),'unvisited',*[hex(x) for x in code if x not in seen])
    for site in (0x4e560c6,0x4e563ae,0x4e56347,0x4e564ba,0x4e564df,0x4e564e4,0x4e564fd):
        corrupt = bytearray(target)
        pos = code[site][2]-start-1 if site!=0x4e564fd else site-start+1
        corrupt[pos] ^= 1
        alt = decode(corrupt)
        for j,(a,b,image) in enumerate(fixtures()):
            if decide(alt,a,b,image,set())!=actual[j]:
                print('detected',hex(start+pos),'fixture',j)
                break
        else:
            raise AssertionError(hex(site))

if __name__=='__main__':
    verify(Path(sys.argv[1]))
