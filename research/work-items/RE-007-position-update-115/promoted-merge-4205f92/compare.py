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

cases=hits=pivots=vacant=rings=0
for n in [1,11,12,30,31,32,33,64,65,128,192]:
    for count in [0,1,mask-1,mask]:
        for mode in range(3):
            dst={2*i:row(i) for i in range(n)}
            image=ph.bulk.bulk(b''.join(pack('<Q',k)+dst[k] for k in range(0,2*min(n,64),2)),count)
            for k in range(128,2*n,2):
                image=ph.insert(image,k,dst[k])
            selected=rng.sample(list(dst),min(n,[64,min(n-1,20) if n<limit else 20,0][mode]))
            keys=sorted(selected+list(range(1,[0,2*(64-len(selected))+1 if n<limit else 65,129][mode],2)))
            src={k:row(i+mode) for i,k in enumerate(keys)}
            data+=pack('<Q',len(image))+image+bytes([len(keys),rng.randrange(len(keys))])
            data+=b''.join(pack('<Q',k)+v for k,v in src.items())
            for node,h,j,key in drain(image):
                if node and key in src:
                    hits+=1
                    pivots+=int(h>0)
                    dst[key],count=merge(key,dst[key],src.pop(key),count)
                    if n>=limit:
                        image=replace(image,key,dst[key])
            vacant+=len(src)
            if n<limit:
                if not src:
                    rings+=1
                    expected+=pack('<4Q',n,0,n,count)+b''.join(pack('<Q',k)+v for k,v in dst.items())
                    cases+=1
                    continue
                if n+len(src)<=64:
                    # Keep this case in the promotion regime by construction.
                    raise AssertionError((n,len(src)))
                image=None
            if image is not None:
                pack_into('<Q',image,32,count)
            if src:
                image=ph.trace(dst,[pack('<Q',k)+v for k,v in src.items()],0,count,image)
            expected+=image
            cases+=1
ph.bulk.compare(sys.argv[1],data,expected)
print(dict(cases=cases,hits=hits,pivots=pivots,residuals=vacant,ring_outputs=rings))
