"""Static arithmetic and load/store analysis of the position ring paths."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_REG
from pathlib import Path
import sys

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
with open("artifacts/node/115/hl-node","rb") as f:
    def block(lo, hi):
        f.seek(lo-4096)
        return list(cs.disasm(f.read(hi-lo),lo))
    split = block(0x4580353,0x4580381)
    loops = [block(a,b) for a,b in [(0x45806d0,0x458071a),(0x4580750,0x4580799)]]
    steps = [block(a,b) for a,b in [(0x4206073,0x42060b1),(0x420636d,0x42063aa)]]

# Evaluate only the integer expressions and memory moves in these basic blocks.
def effects(code, regs, mem, bad=False):
    mask = 2**64-1
    for i in code:
        m = i.mnemonic
        if m in ('je','jne'):
            continue  # copy loop bounds supplied by split
        if m in ('ja','jmp'):
            if m == 'jmp' or a > b:
                break
            continue
        x,y = (list(i.operands)+[None])[:2]
        def name(r):
            n = i.reg_name(r)
            return 'r'+n[1:] if n.startswith('e') else n
        def addr(o):
            t = o.mem
            return regs[name(t.base)] + (regs[name(t.index)]*t.scale if t.index else 0) + t.disp
        def val(o):
            if o.type == CS_OP_REG:
                return regs[name(o.reg)]
            if o.type == CS_OP_IMM:
                return o.imm
            return tuple(mem[addr(o)+k] for k in range(0,o.size,8))
        def scalar(o):
            v = val(o)
            return v[0] if isinstance(v,tuple) and len(v)==1 else v
        if m == 'cmp':
            a,b = scalar(x),scalar(y)
            continue
        if m.startswith('cmov'):
            if not {'cmovae':a>=b,'cmovb':a<b}[m]:
                continue
            z = scalar(y)
        elif m in ('mov','movups'):
            z = scalar(y)
        elif m == 'lea':
            z = addr(y)
        elif m == 'xor':
            z = 0
        elif m in ('sub','add'):
            a,b = scalar(x),scalar(y)
            z = a-b if m=='sub' else a+b
            if bad and i.address==0x4580372:
                z += 1
        elif m in ('inc','neg','dec'):
            v = scalar(x)
            z = {'inc':v+1,'neg':-v,'dec':v-1}[m]
        else:
            raise ValueError(m)
        if isinstance(z,int):
            z &= mask
        if x.type == CS_OP_REG:
            regs[name(x.reg)] = z
        else:
            for k,w in enumerate(z if isinstance(z,tuple) else [z]):
                mem[addr(x)+8*k] = w

def check(cap,h,n,words,bad=False):
    if n == 0:
        assert not words
        return
    r = dict(rsi=0,r12=n,rcx=n)
    effects(split,r,{0:cap,16:h},bad)
    front,back = r['r8']-r['rdx'],r['rbx']
    assert front+back == n
    mem = {4096+8*k:101+k for k in range(cap*9)}
    for loop,count,src,dst in zip(loops,[front,back],[r['rdx'],0],[0,front]):
        regs = dict(rax=8192+72*dst,r8=4096+72*src,r14=4096,rdx=8,rsi=0,rcx=-front)
        if dst:
            regs.update(rsi=8,rdx=0,rcx=front+1,rbx=-back)
        for _ in range(count):
            effects(loop,regs,mem)
    assert [mem[8192+8*k] for k in range(9*n)] == words
    for code,base,head,size,key in zip(steps,[8192,4096],[0,h],[n,cap],['r14','r13']):
        mem.update({16:size,24:base,32:head,40:n})
        for j in range(n):
            regs = dict(rsp=0,rax=mem[40])
            effects(code,regs,mem)
            assert regs[key]==words[j*9] and mem[40]==n-j-1
        assert mem[32]==(head+n)%size

rows = [list(map(int,line.split())) for line in sys.stdin]
assert len(rows)==729
for c,h,n,*data in rows:
    check(c,h,n,data)
print(dict(shapes=len(rows), copied_words=sum(r[2]*9 for r in rows)))
try:
    check(3,2,3,[119+i for i in range(9)]+list(range(101,119)),True)
except AssertionError:
    print("rejected corrupt wrapped remainder")
else:
    raise AssertionError
