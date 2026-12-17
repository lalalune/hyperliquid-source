"""Forward traversal, arithmetic, keyed writeback, residual insertion."""
import random,sys
from struct import pack,pack_into,unpack_from
from check_cursor import drain,ph
from counts import store
from trace import decode
prefix=decode(0x3cd25df,0x3cd2601)
assert prefix[0x3cd25f3][1]=='setb'
limit=prefix[0x3cd25ef][2][1]
assert prefix[0x3cd25fb][2]==[0x3cd2700]
rng=random.Random(3916)
top=1<<63
mask=top*2-1
data,expected=bytearray(),bytearray()
def row(i):
    return pack('<I',i%2)+rng.randbytes(12)+pack('<4qQ',[-top,top-1,0,1,-1,3,-7][i%7],
        -top,top-1,rng.randrange(-top,top),rng.getrandbits(64))+rng.randbytes(8)

# Widened arithmetic from position-merge-448b9d0, independent Python integers.
def merge(k,a,b,count):
    def clip(x,j,unsigned=False):
        v=max(0 if unsigned else -top,min(mask if unsigned else top-1,x))
        if x!=v:
            expected.extend(pack('<QB',k,j))
        return v
    old,*adj,v=unpack_from('<4qQ',a,16)
    add,*inc,w=unpack_from('<4qQ',b,16)
    total=clip(v+w,0,True)
    gross=clip(abs(old)+abs(add),1,True)
    net=clip(old+add,2)
    value=total//gross*abs(net) if gross else 0
    result=store(old,net,count)
    if result!='None':
        count=int(result[5:-1])
    sums=[clip(x+y,j+3) for j,(x,y) in enumerate(zip(adj,inc))]
    return (a if old else b)[:16]+pack('<4qQ',net,*sums,value if value<top-1 else 0)+a[-8:],count

def replace(image,key,row):
    m=image+bytearray(139264-len(image))
    m[135872:135936]=row
    step=ph.c.dispatch
    code=ph.c.root.code
    step(code,0x3cd286e,0x3cd2943,m,r15=0,r14=key,rbx=135176,rcx=0)
    assert unpack_from('<Q',m,135176)[0]==1
    step(code,0x3cd9435,0x3cd957f,m,rsp=135168,r14=135872,rbx=136000)
    return m[:len(image)]

# Reuse the decoded residual loop with a tree iterator instead of a ring.
# For the opaque next() call supply node/slot from an independently
# constructed tree of survivors, whose shape can differ after deletion.
import inspect
assert ph.code[0x4206408][2]==[0x390eca0]
body=inspect.getsource(ph.trace)
assert body.count('if m=="call":')==1
body=body.replace('pc=0x42062fa','''pc=0x42062ff
    if isinstance(source,tuple):
        tree,events=source
        mem=mem[:8192]+tree
        r.update(rax=1,r8=len(events),rcx=8192+40,rdi=0,rsi=1)
        cursor=iter(events)
    else:
        r.update(rax=2)''').replace('for j,entry in enumerate(source):','for j,entry in enumerate([] if isinstance(source,tuple) else source):')
body=body.replace('range(6000)','range(40000)').replace('if m=="call":','''if m=="call" and a==0x390eca0:
            assert r["rdi"]==160 and r["rsi"]==8
            node,height,slot,key=next(cursor,(0,0,0,0))
            pack_into("<3Q",mem,160,8192+node if node else 0,height,slot)
            continue
        if m=="call":''')
body=body.replace('if m=="lea":','if m=="shl": v=value(a)<<value(b)\n        elif m=="lea":')
exec(body,ph.__dict__)

def build(rows,count):
    ordered=sorted(rows)
    image=ph.bulk.bulk(b''.join(pack('<Q',k)+rows[k] for k in ordered[:64]),count)
    for k in ordered[64:]:
        image=ph.insert(image,k,rows[k])
    return image

cases=hits=residuals=tree_pass=ring_pass=0
for n,m,shared in [(0,65,0),(0,192,0),(1,65,1),(30,95,20),(31,65,31),
                    (32,32,32),(33,64,33),(64,64,32),(64,65,34),(64,65,33),
                    (65,31,0),(65,32,1),(96,64,64),(129,129,100),(129,129,97),
                    (160,193,65),(193,130,0),(192,192,192)]:
    for count in ([0] if not n else [0,1,mask-1,mask]):
        dst={top-90+2*i:row(i) for i in range(n)}
        src={k:row(j+3) for j,k in enumerate(sorted(rng.sample(list(dst),shared)+
            [top-91+2*i for i in range(m-shared)]))}
        image=build(dst,count) if n else bytearray()
        source=build(src,1234567)
        for b in [image,source]:
            data+=pack('<Q',len(b))+b
        for node,h,j,key in (drain(image) if n else []):
            if node and key in src:
                hits+=1
                dst[key],count=merge(key,dst[key],src.pop(key),count)
                if n>=limit:
                    image=replace(image,key,dst[key])
        if n<limit:
            image=None
        else:
            pack_into('<Q',image,32,count)
        if src:
            residuals+=len(src)
            if len(src)>=32:
                tree_pass+=1
                remaining=build(src,0)
                arg=(remaining,[e for e in drain(remaining) if e[0]])
            else:
                ring_pass+=1
                arg=[pack('<Q',k)+v for k,v in src.items()]
            image=ph.trace(dst,arg,0,count,image)
        assert image is not None
        expected+=image
        cases+=1
ph.bulk.compare(sys.argv[1],data,expected)
print(dict(cases=cases,hits=hits,residuals=residuals,tree_pass=tree_pass,ring_pass=ring_pass))
