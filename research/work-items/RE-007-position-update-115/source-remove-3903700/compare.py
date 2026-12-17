"""Compare every removal result, shape, and final live entries."""
from check_cursor import drain,ph
from trace import decode
from struct import pack
import sys,random
route=decode(0x3ce5d0e,0x3ce5d25)
assert route[0x3ce5d17][2]==[0x3903700]
assert route[0x3ce5d1c][2][1][3:]==(24,8)
gate=decode(0x3ce5e41,0x3ce5e63)
assert gate[0x3ce5e55][1]=='setb' and gate[0x3ce5e5d][2]==[0x3ce5f8e]
limit=gate[0x3ce5e51][2][1]
remove=decode(0x3903700,0x39038e1)
assert remove[0x39037b2][2]==[0x35b8800]
assert remove[0x39037eb][1:] == ('dec',[('r14',None,1,16,8)])
rng=random.Random(3916)
data,expected=bytearray(),bytearray()
top=1<<63
cases=hits=misses=hit_convert=miss_convert=0
for n in [0,1,2,11,12,30,31,32,33,34,64,65,129,256,512]:
    keys=[top-33+i*2 for i in range(n)]
    rows={k:ph.entry(k,i-10)[8:] for i,k in enumerate(keys)}
    image=bytearray(pack('<5Q',top,0,0,0,0))
    if n:
        image=ph.bulk.bulk(b''.join(pack('<Q',k)+rows[k] for k in keys[:64]),n)
        for k in keys[64:]:
            image=ph.insert(image,k,rows[k])
    ordered={k:image[node+j*64:node+j*64+64] for node,h,j,k in drain(image) if node}
    assert ordered==rows
    for seq in [[0],keys[:1],keys,keys[::-1],rng.sample(keys,n),[0,*keys[::2],*keys,top]]:
        data+=pack('<Q',len(image))+image+pack('<Q',len(seq))+b''.join(pack('<Q',k) for k in seq)
        left=ordered.copy()
        cap,head=top,0
        for k in seq:
            hit=k in left
            expected+=bytes([hit])
            if hit:
                hits+=1
                idx=list(left).index(k)
                if cap!=top and idx<=len(left)-idx-1:
                    head=(head+1)%cap
                expected+=left.pop(k)
            else:
                misses+=1
            if cap==top and len(left)<limit:
                hit_convert+=hit
                miss_convert+=not hit
                cap=len(left)
            expected+=pack('<3Q',cap,head,len(left))
        expected+=b''.join(pack('<Q',k)+v for k,v in left.items())
        cases+=1
ph.bulk.compare(sys.argv[1],data,expected)
print(dict(cases=cases,hits=hits,misses=misses,hit_convert=hit_convert,miss_convert=miss_convert))
