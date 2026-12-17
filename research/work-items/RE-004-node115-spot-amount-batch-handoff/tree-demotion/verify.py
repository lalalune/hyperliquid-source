import collections, hashlib, random, runpy, struct, subprocess, sys
from pathlib import Path
from static_flow import decode, ops, run, mask

gate = runpy.run_path(str(Path(__file__).resolve().parents[1]/'quantity-threshold/verify.py'))
for start, end in [(0x243f3e0,0x243f66e),(0x237a500,0x237a851),(0x2d2d020,0x2d2d959)]:
    decode(start,end,False)

def operand(pc, i=-1):
    return ops[pc][2][i][0]

assert operand(0x2d2d1f6) == 0x243f3e0
assert operand(0x243f492) == 0x1d60b80
assert ops[0x243f50f][1] == 'dec' and operand(0x243f50f)[-1] == 16
assert operand(0x243f5df,0)[-1] == operand(0x237a65e)[-1]-operand(0x237a63d)[-1] == 34
assert operand(0x2d2d4b1) == 0x237a500 and operand(0x237a616) == 0x244ea80
assert operand(0x237a639) == 104 and operand(0x237a724) == 112
assert operand(0x237a6b9) == 0x237a72d and ops[0x237a6b9][1]=='je'
assert ops[0x2d2d41b][1]=='setb' and operand(0x2d2d423)==0x2d2d5a0
assert operand(0x2d2d616)==212
# Dead flags. Lower shift and increment for the sibling integer decoder.
for pc, name, new, extra in [(0x243f40e,'shl','imul',[('r8d',4),(8,4)]),
                             (0x243f432,'inc','add',[(1,8)])]:
    nxt, op, args = ops[pc]
    assert op==name
    if name=='shl':
        assert args==[('r8d',4),(3,1)]
    ops[pc]=nxt,new,args[:1]+extra

rng=random.Random(3908)
raw,out=bytearray(),bytearray()
counts=collections.Counter()
visited=set()
for case in range(2048):
    n=(0,1,6,11,16,30,31,32,33,34,36)[case%11]
    keys=sorted(rng.getrandbits(64) for _ in range(n))
    if n>1:
        keys[0],keys[-1]=0,mask
    mem={8:4096 if n else 0,16:int(n>11),24:n,40:0}
    slots={}
    def node(base, first, size, internal=False):
        mem[base+1242]=size
        for i in range(size):
            rank = pivots[i] if internal else first+i
            mem[base+8+8*i]=keys[rank]
            slots[base,i]=rank
    if n<=11:
        node(4096,0,n)
    else:
        children=(n+12)//12
        pivots=[(n+1)*i//children-1 for i in range(1,children)]
        node(4096,0,children-1,True)
        for j,(l,r) in enumerate(zip([-1]+pivots,pivots+[n])):
            mem[4096+1248+j*8]=8192+j*2048
            node(8192+j*2048,l+1,r-l-1)
    key = rng.getrandbits(64) if not n or case%5==0 else (
        keys[pivots[0]] if n>11 and case%5==1 else rng.choice(keys))
    mem[40]=key
    hit=key in keys
    regs=dict(rsi=8,rdx=40,r9b=0)
    run(0x243f3ee,0x243f467 if hit else 0x243f5df,regs,mem,visited)
    idx=None
    if hit:
        idx=slots[regs['rax'],regs['rsi']]
        assert keys[idx]==key
        counts['inner']+=int(regs['rcx']>0)
    else:
        counts['miss']+=1
    schedule=hit and case%3==0
    rows=[]
    for i,k in enumerate(keys):
        v=bytearray(rng.randbytes(104))
        v[34]=i%2
        if (i==idx and case%7==0) or (case%13==0 and i==n//3):
            v[34]=2
        if schedule and i==idx:
            v[8:16]=bytes(8)
        rows.append(struct.pack('<Q',k)+v)
    raw.extend(struct.pack('<BBQ',n,schedule,key)+b''.join(rows))
    removed=None
    if hit:
        removed=bytearray(rows.pop(idx)[8:])
        if schedule:
            counts['schedule']+=1
            word=lambda i:struct.unpack_from('<Q',removed,i)[0]
            signal=gate['project'](0,word(16),word(48),word(64),key)
            assert len(signal)==28
            removed[64:84]=signal[:8]+bytes([1])*12
    demote=len(rows)<operand(0x2d2d417)
    counts['boundary32']+=len(rows)==32
    if demote:
        counts['demote']+=1
        counts['miss_demote']+=not hit
        for j,row in enumerate(rows):
            if row[42]==operand(0x237a6b6):
                counts['truncated']+=1
                rows=rows[:j]
                break
    if removed is None or removed[34]==operand(0x243f5d9):
        counts['deleted_error']+=hit
        out.append(212)
    else:
        counts['cleanup']+=not rows
        out.append(not rows)
        out.extend(removed)
    out.extend(bytes([not demote,len(rows)])+b''.join(rows))
assert min(counts.values())>0
actual=subprocess.check_output([sys.argv[1]],input=raw)
assert actual==out,next((i for i,(a,b) in enumerate(zip(actual,out)) if a!=b),len(actual))
print('matched 2048',dict(counts),'input/output SHA256',*[hashlib.sha256(b).hexdigest() for b in (raw,out)])
