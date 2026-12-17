"""Static data flow for ring search, shift choice and memmove arguments."""
import sys
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}
with open('artifacts/node/115/hl-node','rb') as f:
    for start,end in [(0x455cb20,0x455cc3c),(0x3ce5d41,0x3ce5df7),(0x45729b0,0x4572c85)]:
        f.seek(start-4096)
        for i in cs.disasm(f.read(end-start),start):
            def operand(o):
                if o.type == CS_OP_IMM:
                    return o.imm
                if o.type == CS_OP_REG:
                    name = i.reg_name(o.reg)
                    if name.startswith('r') and name.endswith('d'):
                        return name[:-1]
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
        if pc==0x3ce5d70:  # row payload saved separately
            r["payload"]=r["rsi"]+8*r["rax"]
            pc=0x3ce5da8
        if pc in (0x3ce5deb,0x3ce5df7):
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
            if target==0x64df568:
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
        cond={'e':zf,'ne':not zf,'a':not cf and not zf,'ae':not cf,'be':cf or zf}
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

def expected(cap,h,n,key):
    mem={0:cap,8:4096,16:h,24:n,32:key,0x64df568:0x64df568}
    for j in range(n):
        base=4096+72*((h+j)%cap)
        for k in range(9):
            mem[base+8*k]=j*10+k
        mem[base]=(1<<63)-5+2*j
        mem[base+24]=j+1
    r=dict(rdi=0,rsi=32)
    flow(0x455cb20,r,mem)
    idx=r['rdx']
    removed=0
    if r['rax']==0:
        r.update(r14=0)
        flow(0x3ce5d41,r,mem)
        removed=mem[r["payload"]+24]
        flow(0x45729b0,dict(rdi=r["rdi"],rsi=r["rsi"],rdx=r['rdx'],rcx=r['rcx'],r8=r['r8'],rsp=8192),mem)
        flow(0x3ce5df0,r,mem)
    else:
        assert r['rax']==1
    result=[idx,removed,mem[16],mem[24]]
    for j in range(mem[24]):
        base=4096+72*((mem[16]+j)%cap)
        result.extend([mem[base],mem[base+24]])
    return result

hits=total=0
for line in sys.stdin:
    c,h,n,k,*result=map(int,line.split())
    exp=expected(c,h,n,k)
    assert exp==result,(c,h,n,k,exp,result)
    total+=1
    hits+=bool(exp[1])
assert total==sum(max(1,c)*(c+1)*(c+3) for c in range(10))
print(dict(total=total,hits=hits,misses=total-hits,memmove_sites=dict(moves)))
