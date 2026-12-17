"""Static data flow for ring search, shift choice and memmove arguments."""
import sys
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}
with open('artifacts/node/115/hl-node','rb') as f:
    for start,end in [(0x455cb20,0x455cc3c),(0x4546900,0x45469fc),(0x455e9d0,0x455ea6b),(0x43bc2f0,0x43bc344),(0x3cd94b4,0x3cd9528),(0x45729b0,0x4572c85)]:
        f.seek(start-4096)
        for i in cs.disasm(f.read(end-start),start):
            def operand(o):
                if o.type == CS_OP_IMM:
                    return o.imm
                if o.type == CS_OP_REG:
                    name = i.reg_name(o.reg)
                    if name.startswith('r') and name.endswith('d'):
                        return name[:-1]
                    if name in ('sil','dil'):
                        return 'r'+name[:2]
                    if name == 'al':
                        return 'rax'
                    return 'r'+name[1:] if name.startswith('e') else name
                m = o.mem
                return (i.reg_name(m.base), i.reg_name(m.index), m.scale, m.disp)
            code[i.address] = (i.address+i.size,i.mnemonic,[operand(o) for o in i.operands])
mask = 2**64-1
moves = Counter()

def flow(pc,r,mem):
    def addr(t):
        base,index,scale,disp = t
        return r[base]+r[index]*scale+disp
    def get(t):
        if isinstance(t,int):
            return t
        if isinstance(t,str):
            return r[t]
        return mem[addr(t)]
    r[None]=0
    zf=cf=False
    for _ in range(300):
        if pc in (0x45469f0,0x3cd9526):
            return
        at=pc
        pc,m,args=code[at]
        r['rip']=pc
        if m=='ret':
            return
        if m in ('nop','push','pop'):
            continue
        x=args[0]
        y=args[1] if len(args)>1 else None
        if m in ('call','jmp'):
            target=get(x)
            if target==0x43bd550:
                assert (r['r8'],r['r9'])==(8,72)
                mem[r['rsp']]=0
                mem[r['rsp']+8]=4096  # successful grow, same symbolic base
            elif target in (0x45729b0,0x455e9d0,0x43bc2f0):
                flow(target,dict(r,rsp=16384),mem)
            elif target in (0x64df568,0x64df508):
                dst,src,length=r['rdi'],r['rsi'],r['rdx']
                assert (dst-4096)%72==(src-4096)%72==length%72==0
                moves[hex(at)]+=1
                buf=[mem[src+k] for k in range(0,length,8)]
                for j,w in enumerate(buf):
                    mem[dst+8*j]=w
                if m=='jmp':
                    return
            else:
                assert m=='jmp'
                pc=target
            continue
        cond={'b':cf,'e':zf,'ne':not zf,'a':not cf and not zf,'ae':not cf,'be':cf or zf}
        if m=='movups':
            if isinstance(x,str):
                r[x]=(mem[addr(y)],mem[addr(y)+8])
            else:
                mem[addr(x)],mem[addr(x)+8]=r[y]
            continue
        if m.startswith('j'):
            if cond[m[1:]]:
                pc=x
            continue
        if m.startswith('cmov'):
            if not cond[m[4:]]:
                continue
            v=get(y)
        elif m.startswith('set'):
            v=int(cond[m[3:]])
        elif m=='xor' and x==y:
            v,cf,zf=0,False,True
        elif m=='lea':
            v=addr(y)
        elif m in ('mov','movzx'):
            v=get(y)
        elif m in ('cmp','test'):
            a,b=get(x),get(y)
            cf,zf=(a<b,a==b) if m=='cmp' else (False,(a&b)==0)
            continue
        elif m in ('not','neg','inc','dec'):
            a=get(x)
            v={'not':~a,'neg':-a,'inc':a+1,'dec':a-1}[m]
            if m!='not':
                zf=(v&mask)==0
                if m=='neg':
                    cf=a!=0
        else:
            a,b=get(x),get(y)
            if m=='sbb':
                v=(a-b-cf)&255
            elif m in ('add','adc'):
                v=a+b+(cf if m=='adc' else 0)
            elif m=='sub':
                v=a-b
            elif m=='shl':
                v=a<<b
            elif m=='shr':
                v=a>>b
            elif m=='or':
                v=a|b
            elif m=='xor':
                v=a^b
            else:
                raise ValueError(m)
            cf,zf=v<0 or v>mask,(v&mask)==0
        if isinstance(x,str):
            r[x]=v&mask
        else:
            mem[addr(x)]=v&mask
    raise AssertionError(hex(pc))

def expected(c,h,n,k):
    mem={0:c,8:4096,16:h,24:n,32:k,0x64df568:0x64df568,0x64df508:0x64df508,
         0x64eabe0:0x455e9d0,0x64e6568:0x43bc2f0}
    def write(base,words):
        for i,w in enumerate(words):
            mem[base+8*i]=w
    for j in range(n):
        write(4096+72*((h+j)%c),[(1<<63)-5+2*j,0,0,j+1,0,0,0,0,0])
    write(512,[k,mask//255,mask//255,mask-4,6,7,8,9,10* (mask//255)])
    r=dict(rdi=0,rsi=32)
    flow(0x455cb20,r,mem)
    old=0
    if r['rax']==1:
        flow(0x4546900,dict(rdi=0,rsi=r['rdx'],rdx=512,rsp=8192),mem)
    else:
        assert r['rax']==0
        mem[8192+24]=0
        flow(0x3cd94b4,dict(rcx=r['rdx'],rsp=8192,rbx=256,r14=520),mem)
        old=mem[272]
    out=[old,mem[0],mem[16],mem[24]]
    for i in range(mem[24]):
        base=4096+72*((mem[16]+i)%mem[0])
        out.extend(mem[base+8*j] for j in range(9))
    return out

total=hits=growth=words=0
for line in sys.stdin:
    c,h,n,k,*result=map(int,line.split())
    exp=expected(c,h,n,k)
    assert exp==[w&mask for w in result],(c,h,n,k,exp,result)
    hits+=bool(exp[0])
    growth+=exp[1]!=c
    words+=len(exp)-4
    total+=1
assert total==3303
print(dict(total=total,hits=hits,growth=growth,live_words=words,copies=dict(moves)))
