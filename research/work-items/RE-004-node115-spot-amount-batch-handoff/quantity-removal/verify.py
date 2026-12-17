import collections, hashlib, random, struct, subprocess, sys
from static_flow import decode, run, ops, mask

decode(0x24cd630,0x24cd74b,False)
decode(0x2d2d020,0x2d2d959,False)
decode(0x2d32af0,0x2d32dde,False)
def arg(pc):
    return ops[pc][2][-1][0]
assert arg(0x2d32b38)==0x2d2d020 and arg(0x2d2d210)==0x24cd630
assert arg(0x2d2d303)==0x24da590 and arg(0x2d2d250)==112
assert ops[0x2d2d2cc][1]=='jae' and arg(0x2d2d2cc)==0x2d2d2e6
assert arg(0x2d2d38f)==arg(0x2d2d610)==2 and arg(0x2d2d616)==212
assert arg(0x2d2d71b)==arg(0x2d32c3d)==1 and arg(0x2d32c50)==0x2a81550

# Propagate source byte indices through the successful copy ranges.
mem={'rsi':list(range(112)), 'rsp':[None]*800, 'r15':[None]*128}
regs={}
for start,end in [(0x254,0x2c0),(0x30f,0x38f),(0x39c,0x40c),(0x5a0,0x610),
                  (0x629,0x6a9),(0x6b4,0x71b),(0x723,0x727)]:
    pc=0x2d2d000+start
    while pc<0x2d2d000+end:
        pc,op,((dst,w),(src,n))=ops[pc]
        assert op.startswith('mov')
        if isinstance(src,tuple):
            base,index,scale,off=src
            assert index is None or (base,index)==('rsi','rax')
            x=mem[base][off:off+n]
        else:
            x=regs[{'bpl':'ebp','ax':'eax'}.get(src,src)][:n]
        if isinstance(dst,tuple):
            base,_,_,off=dst
            mem[base][off:off+w]=x
        else:
            regs[dst]=x
mapping=mem['r15'][16:120]
assert mapping==list(range(8,112)) and regs['ebp']==[42]
print('return indices',mapping)
rng=random.Random(3908)
counts=collections.Counter()
lines,expected,visits=[],bytearray(),set()
for j in range(4096):
    cap=rng.choice([1,2,3,5,8,13,32,63,64])
    head=rng.randrange(cap)
    n=rng.randrange(cap+1)
    keys=sorted(rng.sample(range(256),n))
    if n and j%5==0:
        keys[-1]=mask
    key=rng.choice(keys) if n and j%4 else 256
    lines.append(' '.join(map(str,[cap,head,key,*keys]))+'\n')
    words={5024:7000,0:cap,8:10000,16:head,24:n,32:key}
    slots=[None]*cap
    for i,k in enumerate(keys):
        at=(head+i)%cap
        words[10000+112*at]=k
        row=bytearray(struct.pack('<Q',k))+bytearray((k+b)%256 for b in range(104))
        row[42]=k%3
        slots[at]=row
    r=dict(rdi=0,rsi=32)
    run(0x24cd630,None,r,words,visits)
    miss,pos=r['rax']&1,r['rdx']
    error=struct.pack('<H',arg(0x2d2d616))
    if miss:
        counts['miss']+=1
        expected.extend(error)
    else:
        r.update(r13=0,rsp=5000)
        run(0x2d2d215,0x2d2d254,r,words,visits)
        row=slots[r['rax']//112]
        assert row[:8]==struct.pack('<Q',key)
        tail=n-1-pos
        if tail>=pos:
            counts['prefix']+=1
            counts['wrong_tie_direction']+=tail==pos and min(n-1,cap-head)!=min(n-1,cap-(head+1)%cap)
            src,dst,length=head,(head+1)%cap,pos
            head=dst
        else:
            counts['suffix']+=1
            dst=(head+pos)%cap
            src,length=(dst+1)%cap,tail
        saved=[slots[(src+i)%cap] for i in range(length)]
        for i,x in enumerate(saved):
            slots[(dst+i)%cap]=x
        n-=1
        if row[regs['ebp'][0]]==2:
            counts['err_after_delete']+=1
            expected.extend(error)
        else:
            counts['cleanup']+=n==0
            expected.extend([0,int(n==0)])
            expected.extend(row[i] for i in mapping)
    expected.append(min(n,cap-head))
    for i in range(n):
        expected.extend(slots[(head+i)%cap])
raw=''.join(lines).encode()
out=subprocess.check_output([sys.argv[1]],input=raw)
assert out==expected,next(i for i,(a,b) in enumerate(zip(out,expected)) if a!=b)
assert min(counts.values())>0
print('matched',len(lines),dict(counts),len(out),*[hashlib.sha256(x).hexdigest() for x in (raw,out)])
