"""Static paths on synthetic stores, using the sibling integer decoder."""
import collections, hashlib, random, struct, subprocess, sys
from static_flow import decode, ops, run, mask

for a,b in [(0x2d2e170,0x2d2e979),(0x24cd630,0x24cd74b),(0x237a500,0x237a851),
            (0x24bfeb0,0x24bffd1),(0x26de500,0x26de664)]:
    decode(a,b,False)

def arg(pc, i=-1):
    return ops[pc][2][i][0]

for pc,addr in [(0x2d2e4c7,0x237a500),(0x2d2e5b5,0x24cd630),(0x2d2e614,0x23a94f0),
                (0x2d2e716,0x24bfeb0),(0x2d2e8c7,0x26de500)]:
    assert ops[pc][1]=='call' and arg(pc)==addr
assert [ops[x][1] for x in (0x2d2e44f,0x2d2e5c9)]==['setb','setae']
assert arg(0x24bff6a)==arg(0x2d2e761)==112 and arg(0x26de5bc)==104
assert ops[0x26de615][1]=='inc' and arg(0x26de615)[-1]==16
assert arg(0x237a65e)[-1]-arg(0x237a63d)[-1]==34
# inc carry dead. Model SIMD copies as 128-bit word moves.
nxt,op,args=ops[0x2d2e809]
assert op=='inc'
ops[0x2d2e809]=nxt,'add',args+[(1,8)]
for pc,(nxt,op,args) in ops.items():
    if 0x2d2e83a<=pc<0x2d2e88d and op in ('movaps','movups'):
        ops[pc]=nxt,'mov',args

rng=random.Random(3908)
counts=collections.Counter()
raw=bytearray()
expected=bytearray()
visited=set()
controls=collections.defaultdict(list)
for case in range(3072):
    n=[0,1,11,30,31,32,33,62,63,64,65,70][case%12]
    tree=case//12%2
    if tree and n==32:
        controls['inclusive demotion'].append((len(expected),0))
    cap=max(1,n)+rng.choice([0,0,3,8])
    head=rng.randrange(cap)
    keys=sorted(rng.getrandbits(64) for _ in range(n))
    if n>=2:
        keys[0],keys[-1]=0,mask
    key=rng.choice(keys) if n and case//24%2 else rng.getrandbits(64)
    bad=rng.randrange(n) if tree and 0<n<32 and case//48%4==0 else 255
    raw.extend((' '.join(map(str,[tree,cap,head,key,bad,case,*keys]))+'\n').encode())
    values=[bytearray([i+3]*104) for i in range(n)]
    if bad!=255:
        values[bad][34]=arg(0x237a6b6)
    value=bytes((case+i)%256 for i in range(104))
    if tree and n<arg(0x2d2e44b):
        counts['demote']+=1
        counts['truncated']+=bad!=255
        keys,values=keys[:bad],values[:bad]
        tree,head,n=0,0,len(keys)
    miss=key not in keys
    if not tree:
        mem={0:cap,8:4096,16:head,24:n,32:key}
        for i,k in enumerate(keys):
            mem[4096+112*((i+head)%cap)]=k
        regs=dict(rdi=0,rsi=32,rbx=0)
        run(0x24cd630,None,regs,mem,visited)
        assert regs['rax']==int(miss)
        pos=regs['rdx']
        counts['split']+=head+n>cap
        if miss and n>=arg(0x2d2e5c5):
            if n==64:
                controls['late promotion'].append((len(expected),0))
            counts['promote']+=1
            tree=1
        elif not miss:
            if n>=64:
                controls['promotion on hit'].append((len(expected),1))
            counts['large_duplicate']+=n>=64
            regs['rcx']=n
            run(0x2d2e73e,0x2d2e83a,regs,mem,visited)
            assert mem[regs['rax']-8]==key
    if tree:
        children=(n+12)//12
        pivots=[(n+1)*i//children-1 for i in range(1,children)]
        mem={8:4096,16:1}
        slots={}
        def node(base, ranks):
            mem[base+1242]=len(ranks)
            for i,rank in enumerate(ranks):
                mem[base+8+8*i]=keys[rank]
                slots[base+96+i*104]=rank
        node(4096,pivots)
        for j,(l,r) in enumerate(zip([-1]+pivots,pivots+[n])):
            mem[4096+1248+j*8]=8192+j*2048
            node(8192+j*2048,range(l+1,r))
        regs=dict(rbx=0,r12=key,r9b=0)
        run(0x2d2e7c9,0x2d2e891 if miss else 0x2d2e83a,regs,mem,visited)
        if miss:
            pos=sum(k<key for k in keys)
            assert regs['rax']>=8192
            child=(regs['rax']-8192)//2048
            assert pos==([-1]+pivots)[child]+1+regs['rcx']
        else:
            pos=slots[regs['rax']]
            counts['internal']+=pos in pivots
    counts[('tree' if tree else 'ring')+('_new' if miss else '_replace')]+=1
    if miss:
        keys.insert(pos,key)
        values.insert(pos,value)
    else:
        assert keys[pos]==key
        regs['rsp']=40000
        dest=regs['rax']
        for offset in range(0,104,16):
            mem[40224+offset]=int.from_bytes(value[offset:offset+16],'little')
        run(0x2d2e83a,0x2d2e88d,regs,mem,visited)
        values[pos]=b''.join(mem[dest+i].to_bytes(min(16,104-i),'little') for i in range(0,104,16))
    expected.extend([tree,len(keys)])
    for k,v in zip(keys,values):
        expected.extend(struct.pack('<Q',k)+v)
got=subprocess.check_output([sys.argv[1]],input=raw)
assert got==expected
print('matched',case+1,len(got),dict(counts),hashlib.sha256(raw).hexdigest(),hashlib.sha256(got).hexdigest())
assert len(controls)==3
for name,changes in controls.items():
    assert all(got[i]!=wrong for i,wrong in changes)
    print('control',name,len(changes))
