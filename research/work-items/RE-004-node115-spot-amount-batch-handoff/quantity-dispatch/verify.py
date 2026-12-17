from static_flow import decode, ops, run, mask
import runpy, sys, struct, hashlib, subprocess, random, collections
from pathlib import Path

gate = runpy.run_path(str(Path(__file__).resolve().parents[1]/'quantity-threshold/verify.py'))
decode(0x2d301b0,0x2d3082e,False)
decode(0x24cd630,0x24cd74b,False)
for a,b in [(0x1ee,0xee9),(0x1f6,0xef1),(0x27f,0xf82)]:
    assert gate['arg'](a)==gate['arg'](b)
assert gate['arg'](0x42c)==0x2d30eb0
assert [ops[0x2d30000+i][1] for i in (0x1126,0x1133,0x1140)]==['setl','setb','jb']
assert [gate['arg'](i)[-1] for i in (0x1122,0x112f,0x1138)]==[96,100,104]
# INC before CMP, with dead carry (same as sibling quantity-tree).
pc=0x2d30f49
nxt,op,args=ops[pc]
assert op=='inc' and ops[nxt][1]=='cmp'
ops[pc]=nxt,'add',args+[(1,8)]
rng=random.Random(3908)
visits=set()
counts=collections.Counter()
data,expected=[],[]
edges=[0,1,2,2**63,mask-1,mask]
for j in range(4096):
    total=rng.choice([1,2,3,mask,2**63])
    seconds=gate['bits'](rng.choice([0.,59.9999,60.,120.,1e22]))
    amount,fixed,counter=[rng.choice(edges) for _ in range(3)]
    key=9 if j%19==0 else 2
    tag=[418,418,418,200,200,201][j%6]
    word=rng.getrandbits(64)
    first=[rng.getrandbits(32) for _ in range(3)]
    context=first.copy()
    if j%4!=3:
        context[j%4]^=1<<31
    rows=[]
    mem={0x64e4ea8:0x4524e40,16:10000,24:j%5,1048:amount,1056:fixed,
         3048:81,3056:73,3064:71}
    for n in range(j%5):
        for i,x in enumerate([1+int(j%11==0 and n==1),rng.choice(edges),rng.choice(edges)]):
            rows.append(x)
            mem[10600+648*n+8*i]=x
    data.append(' '.join(map(str,[total,seconds,amount,fixed,counter,key,tag,word,*first,*context,j%5,*rows]))+'\n')
    v=bytearray(104)
    struct.pack_into('<QQ',v,8,total,seconds)
    struct.pack_into('<QQQ',v,48,amount,fixed,counter)
    route=0
    payload=b''
    if key==2:
        route=3
        regs=dict(r13=0,rbp=1000,rsp=3000,r12=7,r15=key,rbx=81)
        if tag==418:
            route=1
            run(0x2d3039a,0x2d30419,regs,mem,visits)
        elif tag==200:
            idx=word^gate['arg'](0x2c9) if word>>63 else gate['arg'](0x2e1)
            if not (gate['arg'](0x2ea)>>(idx%64))&1:
                route=2
        if route in [1,2]:
            run(0x2d30419,0x2d3042c,regs,mem,visits)
            assert [regs[r] for r in ('rdi','rsi','rdx','rcx','r8')]==[71,81,key,73,7]
            # Resolve the forwarded key on a three-entry tree and split ring.
            tree={8:20000,16:0,20000+0x4da:3,20008:1,20016:2,20024:3}
            tr=dict(rbp=0,rbx=regs['rdx'],rsp=3000,r13=7,r14=71,r8b=0)
            run(0x2d30f01,0x2d30fda,tr,tree,visits)
            assert tr['r12']==20200
            ring={0:4,8:20000,16:3,24:3,32:regs['rdx'],20336:1,20000:2,20112:3}
            rr=dict(rdi=0,rsi=32,rbp=0,rsp=3000,r13=7,r14=71)
            run(0x24cd630,None,rr,ring,visits)
            run(0x2d30f87,0x2d30fda,rr,ring,visits)
            assert rr['r12']==20008
            def stamp(t):
                return struct.pack('<III',*t)
            def ordered(t):
                return struct.unpack('<iII',stamp(t))
            adjust=ordered(first)<ordered(context)
            counts['unsigned_first']+=adjust!=(first<context)
            counts['signed_tail']+=adjust!=(struct.unpack('<iii',stamp(first))<struct.unpack('<iii',stamp(context)))
            counts['equal']+=first==context
            result=gate['project'](total,seconds,mem[1048],counter,key)
            counts['stale_action']+=result!=gate['project'](total,seconds,amount,counter,key)
            counts['unchanged_418']+=route==1 and mem[1048]==amount
            result=result.replace(gate['time'],bytes([99])*12 if adjust else stamp(first))
            struct.pack_into('<QQ',v,48,mem[1048],mem[1056])
            v[64:84]=result[:20]
            payload=result[20:]
    counts['route'+str(route)]+=1
    expected.extend([str(route)+(v+payload).hex()]*2)
raw=''.join(data).encode()
out=subprocess.check_output([sys.argv[1]],input=raw)
actual=out.decode().splitlines()
assert actual==expected,next((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b)
assert min(counts.values())>0
print('matched',len(actual),dict(counts))
print('input and output',*[hashlib.sha256(x).hexdigest() for x in [raw,out]])
