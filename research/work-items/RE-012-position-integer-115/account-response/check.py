"""Decode #115 RIP operands and compare the two SSE2 u64 paths."""
from pathlib import Path
from random import Random
from struct import pack, unpack, unpack_from
from collections import Counter
import sys
import capstone as cs
here=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import bits, compare, deps, elf, records, src
a,b=0x2b91f90,0x2b92582
records([(a,b),(0x3beb980,0x3bebd62),(0x446bdd0,0x446bf59)],
        [(0x64e6d20,0x3beb980),(0x64e5078,0x446bdd0)],
        [(0x2b91ff5,0x2b92084),(0x2b92148,0x2b921f4),
         (0x2b9227a,0x2b92380),(0x2b9242c,0x2b9245f)])
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
code={i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
print('capstone',cs.__version__,len(code))
def rip(pc,fmt):
    i=code[pc]
    op=i.operands[-1]
    assert i.reg_name(op.mem.base)=='rip'
    addr=pc+i.size+op.mem.disp
    print(hex(pc),hex(addr),elf[addr:addr+op.size].hex())
    return unpack_from('<'+fmt,elf,addr)
lo,hi=rip(0x2b9227f,'II')
bias=rip(0x2b92293,'dd')
mask=rip(0x2b922ee,'QQ')
upper=rip(0x2b922f6,'QQ')
lower=rip(0x2b92320,'QQ')
adjust=rip(0x2b92331,'dd')
scalar,=rip(0x2b9233d,'d')
pair=rip(0x2b92345,'dd')
assert pair==(scalar,scalar)==(1e6,1e6)
assert [i.operands[0].mem.disp for pc,i in code.items() if 0x2b9242c<=pc<0x2b9244a]==[24,32,48,64,80,96]
def double(x):
    return unpack('<d',pack('<Q',x))[0]
def split(x):
    # unpcklps, subpd, unpckhpd and addpd
    l=double((lo<<32)|(x&0xffffffff))-bias[0]
    h=double((hi<<32)|(x>>32))-bias[1]
    return h+l
def paired(x,i):
    # psrlq, pand, por, subpd and addpd
    h=double((x>>32)|upper[i])-adjust[i]
    return h+double((x&mask[i])|lower[i])
def signed(x):
    return float(unpack('<q',pack('<Q',x))[0])
def expected(w):
    stack=dict(zip(range(0x98,0xd8,8),w[:8]))
    stack[0x1c8]=w[9]
    lanes=[signed(stack[0x98]),split(stack[0xa8]),signed(stack[0xb0]),
           split(stack[0xa0]),signed(stack[0xb8]),split(stack[0xc8]),
           signed(stack[0xd0]),paired(stack[0xc0],0),paired(stack[0x1c8],1),signed(w[-1])]
    return [bits(v/scale) for v,scale in zip(lanes,[scalar,*pair,*pair,*pair,*pair,scalar])]

rng=Random(3921)
edge=[0,1,999999,1000000,2**64-1]
for k in [31,32,52,53,54,62,63,64]:
    edge.extend(2**k+d for d in [-1025,-1024,-1023,-3,-1,0,1,3,1023,1024,1025] if 0<=2**k+d<2**64)
cases=[[n]*13 for n in edge]+[[1<<k if j==i else 0 for j in range(13)]
                              for i in range(13) for k in range(64)]
cases.extend([rng.getrandbits(64) for _ in range(13)] for _ in range(1024))
desc=pack('<Iiii',1,(1970<<13)+16,1,234567890).hex()
obj=(bytes(96)+pack('<iii',(1970<<13)+16,2,0)).hex()
def row(q,d):
    return pack('<QIIqqqqqQII',10000,1,d,0,q,91,-2,33,0,49,0).hex()
inputs,outputs=[],[]
stats=Counter()
for i,w in enumerate(cases):
    kind=i%3
    head=[2,4096,1,2] if kind else [2**63,0,0,0]
    mode=desc if kind else bytes(16).hex()
    slots=row(2,1)+row(0,0) if kind==1 else row(0,0)+row(2,1)
    inputs.append(' '.join(map(str,[*head,*w,mode,obj,slots]))+'\n')
    out='1234 4 65:1:1:0:4611686018427387904:3:0' if kind else '2000 0'
    outputs.append(f'{expected(w)} {out}')
    stats[kind]+=1
inputs.append(' '.join(map(str,[1,4096,0,1,*cases[-1],desc,obj,row(2,0)]))+'\n')
outputs.append('Batch(Producer(Direct(Numeric(ZeroDivisor))))')
print(stats,outputs[-2])
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs",grouped=src/"grouped.rs")
deps.update(position_cursor=src/'position_cursor.rs',response_batch=src/'response_batch.rs')
deps.update(tree_batch=src/'tree_batch.rs',position_input=src/'position_input.rs')
deps.update(account_batch=src/'account_batch.rs')
compare(here,src/'account_response.rs',deps,inputs,outputs,[
    ('signed(a[0])','a[0] as f64'),('a[2] as f64','signed(a[2])'),
    ('signed(b[3])','signed(b[2])'),('b[1] as f64','b[0] as f64'),
    ('c[1] as f64','c[2] as f64'),('account_word as f64','account_word as u64 as f64'),
    ('v / 1_000_000.0','v * 0.000001')])
