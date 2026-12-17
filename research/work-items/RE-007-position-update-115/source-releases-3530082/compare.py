"""Feed the actual post-removal allocations to the decoded forward next."""
from check_cursor import ph,drain
from struct import pack, unpack_from
import random, subprocess, sys, hashlib, json
rng=random.Random(3916)
data=bytearray()
expected=bytearray()
cases=[]
for n in [33,64,93,129,257,513]:
    keys=[2**63-80+2*i for i in range(n)]
    rows={k:ph.entry(k,i-10)[8:] for i,k in enumerate(keys)}
    image=ph.bulk.bulk(b''.join(pack('<Q',k)+rows[k] for k in keys[:64]),n)
    for k in keys[64:]:
        image=ph.insert(image,k,rows[k])
    for order in [keys,keys[::-1],rng.sample(keys,n)]:
        for stop in sorted({32,max(n//2,32),n-1}):
            seq=order[:n-stop]
            data+=pack('<Q',len(image))+image+pack('<Q',len(seq))
            left=rows.copy()
            for k in seq:
                data+=pack('<Q',k)
                expected+=b'\1'+left.pop(k)+pack('<3Q',1<<63,0,len(left))
            expected+=b''.join(pack('<Q',k)+v for k,v in left.items())
            cases.append((len(image),left,n))
run=subprocess.run([sys.argv[1]],input=data,capture_output=True,check=True)
assert run.stdout==expected, 'returned rows or residuals'
pos=visits=pivots=released=0
for size,left,n in cases:
    image=bytearray(run.stderr[pos:pos+size])
    pos+=size
    assert unpack_from('<2Q',image,24)==(len(left),n)
    events=drain(image)
    seen={}
    for node,h,j,key in events:
        if not node:
            assert unpack_from("<3Q",run.stderr,pos)==(0,h,j), "release offset or size"
            pos+=24
            released+=1
            continue
        assert unpack_from('<3Q',run.stderr,pos)==(node,h,j), 'cursor coordinates'
        pos+=24
        visits+=1
        pivots+=int(h>0)
        seen[key]=image[node+j*64:node+j*64+64]
    assert list(seen.items())==list(left.items())
assert pos==len(run.stderr)
print(json.dumps(dict(images=len(cases),live=visits,internal=pivots,decoded_releases=released,
    compared_output=len(expected),output=hashlib.sha256(expected).hexdigest(),
    image_and_cursor_trace=hashlib.sha256(run.stderr).hexdigest())))
