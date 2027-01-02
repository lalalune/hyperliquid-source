"""Static byte flow from two #115 straight-line copy sequences."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output as run
import sys
import capstone as cs

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
if not (__debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 #3921 Linux x86-64 #115', digest, sys.version.split()[0], cs.__version__)
print(run(['rustc','+1.95.0','-Vv'],text=True))
print(run(['readelf','--version'],text=True).splitlines()[0])
frames = run(['readelf','-wf',node],text=True).splitlines()
for a,b in [(0x25055d0,0x2505b68),(0x2aeaef0,0x2af0654),(0x2cb6500,0x2cbbbdf),
            (0x5a8bec0,0x5a8c0e8)]:
    row, = [l for l in frames if f'pc={a:016x}..{b:016x}' in l]
    print(row)
rels = run(['readelf','-rW',node],text=True).splitlines()
for slot,name in [(0x64df508,'memcpy@'),(0x64df480,'6355830'),(0x64e7130,'5a8bec0'),
                  (0x64e1088,'15516f0'),(0x64e1078,'154c700')]:
    row, = [l for l in rels if l.startswith(f'{slot:016x} ') and name in l]
    print(row)

md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
def decode(a,b):
    data = elf[a-4096:b-4096]
    print(hex(a),len(data),sha256(data).hexdigest())
    ops = []
    for i in md.disasm(data,a):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
        ops.append((i.mnemonic,[(o.type,i.reg_name(o.reg) if o.type==1 else o.imm
                     if o.type==2 else (i.reg_name(o.mem.base),o.mem.disp),o.size)
                     for o in i.operands],i.address+i.size))
    if not (ops[-1][-1]==b):
        raise AssertionError()
    return ops

decode(0x25056ec,0x2505705)
decode(0x250591c,0x250597f)
wrapper = decode(0x250597f,0x2505a81)
decode(0x5a8bec0,0x5a8bf61)
decode(0x2aef329,0x2aef341)
decode(0x2cba2b7,0x2cba2cf)

def flow(site,assembly,flag,shift):
    mem = bytearray([204])*0x10000
    def mark(a,n,tag):
        mem[a:a+n]=bytes((i>>shift)&255 for i in range(tag,tag+n))
    def store(a,n,value):
        mem[a:a+n]=value.to_bytes(n,'little')
    def load(a,n):
        return int.from_bytes(mem[a:a+n],'little')
    role = site[0][1][1][1][1]
    if not (site[-1][1][0][1]==0x25055d0):
        raise AssertionError()
    base,stack,heap = 0x1000,0x2000,0xA000
    mark(base,0x6a8,0)
    store(base+7,1,flag)
    store(base+8,8,0x12345678)
    mark(stack+0x13e0,0x6d0,0x2000)
    mark(0x5000+site[3][1][1][1][1],0x6c0,0x3000)
    r = dict(rsp=base,r15=stack+role,rbx=site[4][1][1][1])
    for part in [wrapper,assembly]:
        if part is assembly:
            r = dict(rsp=0x5000,rbx=stack)
        for op,args,end in part:
            r['rip']=end
            def addr(x):
                return r[x[1][0]]+x[1][1]
            def val(x):
                if x[0]==1:
                    return r[x[1]]
                if x[0]==2:
                    return x[1]
                if x[1][0]=='rip':
                    return addr(x)
                return load(addr(x),x[2])
            dst=args[0]
            if op=='call':
                slot=val(dst)
                if slot==0x64df480:
                    if not (r['edi']==0x1498):
                        raise AssertionError()
                    r['rax']=heap
                else:
                    if not (slot==0x64df508):
                        raise AssertionError()
                    a,b,n=r['rdi'],r['rsi'],r['edx']
                    if not (abs(a-b)>=n):
                        raise AssertionError()
                    mem[a:a+n]=mem[b:b+n]
                    r['rax']=a
            elif op=='lock inc':
                store(addr(dst),8,val(dst)+1)
            elif op=='cmp':
                neq=val(dst)!=val(args[1])
            elif op in ('test','je'):
                if not (r['rax']==heap):
                    raise AssertionError()
            else:
                if not (op in ('mov','movups','lea','setne')):
                    raise AssertionError()
                v = int(neq) if op=='setne' else addr(args[1]) if op=='lea' else val(args[1])
                if dst[0]==1:
                    r[dst[1]]=v
                else:
                    store(addr(dst),dst[2],v)
    if not (load(0x5000+0x2f30,8)==heap):
        raise AssertionError()
    return mem[heap:heap+0x1498]

for start,a,b in [(0x2aed829,0x2aedbf6,0x2aedcaa),(0x2cb8e49,0x2cb91e0,0x2cb9294)]:
    site,assembly=decode(start,start+39),decode(a,b)
    expected=b''.join(flow(site,assembly,f,s) for s in [0,8] for f in range(256))
    for mode in ('debug','release','swap','flag'):
        actual=run(['work/miown/'+mode])
        if not (len(actual)==len(expected)):
            raise AssertionError()
        diff=[i for i,(x,y) in enumerate(zip(expected,actual)) if x!=y]
        print(hex(start),mode,len(actual),sha256(actual).hexdigest(),len(diff),diff[:6])
        if mode=='swap':
            if not (diff and all(0x168 <= i%0x1498 < 0x6b8 for i in diff)):
                raise AssertionError()
        elif mode=='flag':
            if not (len(diff)==508 and all(i%0x1498==0x700 for i in diff)):
                raise AssertionError()
        else:
            if not (not diff):
                raise AssertionError()
