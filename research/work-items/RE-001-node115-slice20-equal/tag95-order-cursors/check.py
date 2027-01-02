"""Compare the two compiled iterator builders at the order call."""
import capstone, hashlib, struct, subprocess as sp, sys
from pathlib import Path
from collections import Counter

node = 'artifacts/node/115/hl-node'
data = Path(node).read_bytes()
digest = hashlib.sha256(data).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(digest, capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
start,end,inner = 0x4e02ca0,0x4e02e3a,0x4e5c5a0
target = data[start-4096:end-4096]
obj = Path(sys.argv[1])
def lines(*args):
    return sp.check_output(args,text=True).splitlines()
frames = lines('readelf','-wf',node)
for a,b in [(start,end),(inner,0x4e5cc94),(0x4d3caa0,0x4d3cb24),(0x5820060,0x58200e4)]:
    row, = [r for r in frames if f'pc={a:016x}..{b:016x}' in r]
    print(row)
    if b-a==132:
        jump, = [i for i in md.disasm(data[a-4096:b-4096],a)
                 if i.mnemonic=='jmp' and i.operands[0].type==2 and i.operands[0].imm==start]
        print(hex(jump.address),jump.bytes.hex(),jump.mnemonic,jump.op_str)
def symbol(name):
    row, = [r for r in lines('objdump','-t',obj) if ' F ' in r and name in r]
    print(row)
    offset,_,_,section,size,label = row.split()
    out = obj.with_suffix('.raw')
    sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
    raw = out.read_bytes()
    if not (int(offset,16)==0 and int(size,16)==len(raw)):
        raise AssertionError()
    return section,label,raw
sec,_,raw = symbol('7compare')
callee,_,_ = symbol('5order')
rel, = [r for r in lines('objdump','-r','-j',sec,obj) if 'R_X86' in r]
print(rel)
pos,kind,sym = rel.split()
field = int(pos,16)
if not (kind=='R_X86_64_PLT32' and sym==callee+'-0x0000000000000004'):
    raise AssertionError()
if not (raw[field-1:field+4]==b'\xe8'+bytes(4)):
    raise AssertionError()
print('unplaced',raw.hex())
placed = bytearray(raw)
struct.pack_into('<i',placed,field,inner-start-field-4)
def check(ok):
    if not ok:
        raise ValueError('invalid cursor trace')

# Adapted from the sibling MIT tag95-headers/replay.py.
mask = 2**64-1
aliases = dict(dl='rdx',al='rax',esi='rsi',ecx='rcx',r11b='r11',r9b='r9',eax='rax',edi='rdi',edx='rdx',dil='rdi',ebx='rbx',
               r10b='r10',r8b='r8',r8d='r8',r9d='r9',r10d='r10',r11d='r11')

def decode(blob,base,show=False):
    code = {}
    for i in md.disasm(blob,base):
        if show:
            print(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        args = []
        for x in i.operands:
            if x.type == 1:
                name = i.reg_name(x.reg)
                args.append(aliases.get(name,name))
            elif x.type == 2:
                args.append(x.imm & mask)
            else:
                if x.mem.index:
                    check(i.mnemonic=='lea' and x.mem.scale==1 and not x.mem.disp)
                    args.append((i.reg_name(x.mem.base),i.reg_name(x.mem.index)))
                    continue
                check(not x.mem.index and x.size==8)
                args.append((i.reg_name(x.mem.base),x.mem.disp))
        names = i.op_str.split(', ')
        if i.mnemonic=='mov' and names[0] in ('al','dl'):
            check(names in (['al','dl'],['dl','r8b']))
        code[i.address] = (i.mnemonic,args,i.address+i.size,names[0])
    check(i.address+i.size == base+len(blob))
    return code

def evaluate(code,pc,inputs,reply,seen):
    reg = {'rdi':0,'rsi':32,'rsp':4096,'rbx':123}
    mem = dict(enumerate(inputs))
    output = ()
    def get(x):
        if isinstance(x,int):
            return x
        if isinstance(x,str):
            return reg[x]
        loc = reg[x[0]]+x[1]
        check(loc%8==0)
        return mem[loc//8]
    for _ in range(140):
        seen.add(pc)
        m,args,pc,dst = code[pc]
        if m == 'ret':
            check(reg['rsp']==4096 and reg['rbx']==123)
            return output,reg['rax'] & 255
        a = args[0]
        if len(args)==2:
            b = args[1]
        if m in ('mov','movabs'):
            if isinstance(a,tuple):
                check(a[0]=='rsp' and a[1]%8==0)
                mem[(reg['rsp']+a[1])//8] = get(b)
            elif dst in ('al','dl'):
                check(reg[a]==0)
                reg[a] = get(b)&255
            else:
                reg[a] = get(b)
        elif m=='lea':
            reg[a] = (reg[b[0]]+get(b[1]))&mask
        elif m=='push':
            reg['rsp'] -= 8
            mem[reg['rsp']//8] = get(a)
        elif m=='pop':
            reg[a] = mem[reg['rsp']//8]
            reg['rsp'] += 8
        elif m=='xor':
            check(a==b)
            reg[a] = 0
            x,y = 0,0
        elif m=='neg':
            overflow = get(a)==1<<63
            reg[a] = -get(a)&mask
        elif m=='test':
            x,y = get(a)&get(b),0
        elif m in ('cmp','sub'):
            x,y = get(a),get(b)
            if m=='sub':
                reg[a] = (x-y)&mask
        elif m=='add':
            reg[a] = (get(a)+get(b))&mask
        elif m=='shl':
            reg[a] = (get(a)<<get(b))&mask
        elif m=='setne':
            reg[a] = (reg.get(a,0)&~255) | int(x!=y)
        elif m.startswith('cmov'):
            if {'cmovae':x>=y,'cmove':x==y,'cmovb':x<y,'cmovbe':x<=y}[m]:
                reg[a] = get(b)
        elif m=='call':
            check(a==inner)
            check(not output and reg['rsi']==reg['rdi']+72)
            def live(side):
                count = 5 if get((side,0))==2 else 9
                return tuple(get((side,i*8)) for i in range(count))
            output = live('rdi'),live('rsi')
            reg['rax'] = reply
        elif m=='jno':
            if not overflow:
                pc = a
        elif {'ja':x>y,'je':x==y,'jne':x!=y,'jmp':True}[m]:
            pc = a
    raise ValueError('no return')

for blob in (target,raw):
    print('body',len(blob),hashlib.sha256(blob).hexdigest())
t,c = decode(target,start,True),decode(bytes(placed),start,True)
def cursor(header):
    cap,base,head,n = header
    if cap==1<<63:
        half = (int(bool(base)),0,base,head)
        return half+half+(n if base else 0,)
    first = min(n,cap-head)
    return (2,base+head*32 if n else base,base+(head+first)*32 if n else base,
            base,base+(n-first)*32)
def headers(base):
    yield (1<<63,0,7,0)
    for level in range(3):
        for n in [0,1,11,35,215]:
            yield (1<<63,base,level,n)
    yield (0,base,0,0)
    for cap in [1,3,8]:
        for head in range(cap):
            for n in range(cap+1):
                yield (cap,base,head,n)
def compare():
    stats = Counter()
    seen,compiled = set(),set()
    for a in headers(512):
        for b in headers(8192):
            ref = cursor(a),cursor(b)
            for reply in (0,1,255):
                expected = ref,reply
                x = evaluate(t,start,a+b,reply,seen)
                y = evaluate(c,start,a+b,reply,compiled)
                if not (expected==x==y):
                    raise AssertionError((a,b,expected,x,y))
                stats[ref[0][0],ref[1][0]]+=1
    if not (seen==t.keys() and compiled==c.keys()):
        raise AssertionError()
    print('complete',len(t),len(c),len(target),len(raw),'extent-mismatch',sum(stats.values()),stats)
    for va in [0x4e02cca,0x4e02d85,0x4e02dd1,0x4e02de2,0x4e02e2e]:
        bad = bytearray(target)
        bad[va-start] ^= 1
        changed = decode(bytes(bad),start)
        for h in headers(512):
            try:
                if evaluate(changed,start,h+h,1,set())==((cursor(h),cursor(h)),1):
                    continue
            except ValueError:
                pass
            print('detected',hex(va),h)
            break
        else:
            raise AssertionError(hex(va))
if __name__=='__main__':
    compare()
