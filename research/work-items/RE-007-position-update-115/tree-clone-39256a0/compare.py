"""Propagate decoded clone blocks over disjoint synthetic arenas."""
import hashlib, inspect, random, subprocess, sys
from struct import pack, pack_into, unpack_from
import check_cursor as cursor
import physical as ph
from trace import decode

code = decode(0x39256b1, 0x39259f9)
for _,_,args in code.values():
    for i,arg in enumerate(args):
        if arg in (("dx",2),("di",2)):
            args[i]=("r"+arg[0],2)
assert decode(0x4205f92,0x4205f97)[0x4205f92][2]==[0x39256a0]
# Use cursor's decoded operand evaluation. Model ABI callee-save and stack
# frames at recursive calls, replacing only allocation with a bump arena.
body = inspect.getsource(cursor.propagate).replace('"movups"', '"movups","movaps"')
body = body[:body.index('        if m=="call":')] + '''
        if m=="call":
            if a==0x39256a0:
                propagate(events,code,0x39256b1,stop,mem,rdi=r["rdi"],rsi=r["rsi"],
                          rdx=r["rdx"],rsp=r["rsp"]-288)
            else:
                assert ptr(a)==0x64df480
                size=r["rdi"]
                assert size in (808,904)
                r["rax"]=events[0]
                events[0]+=size
                events.append(size)
            continue
''' + body[body.index('        width='):]
exec(body)

def snapshot(image):
    src=160000
    mem=bytearray(src)+image+bytearray(8192)
    root,height,n=unpack_from('<3Q',image,8)
    mem[:8]=image[:8]
    events=[40]
    if n:
        def relocate(node,h):
            if h:
                length,=unpack_from('<H',image,node+802)
                for j in range(length+1):
                    at=node+808+8*j
                    child,=unpack_from('<Q',image,at)
                    pack_into('<Q',mem,src+at,src+child)
                    relocate(child,h-1)
        relocate(root,height)
        propagate(events,code,0x39256b1,0x39259f9,mem,rdi=8,rsi=src+root,
                  rdx=height,rsp=len(mem)-256)
    assert events[0]<=src
    return mem[:events[0]],events[1:]

def inputs():
    rng=random.Random(3916)
    yield bytearray(pack('<5Q',1<<63,0,0,0,7))
    for n in [*range(1,65),65,95,128,256,512,900]:
        image=ph.bulk.bulk(b''.join(ph.entry(2*k,-k) for k in range(min(n,64))),37)
        for k in rng.sample(range(64,n),max(0,n-64)):
            image=ph.insert(image,2*k,ph.entry(k,k)[8:])
        yield image
        if n in (11,12,64,512):
            copy=image.copy()
            pack_into('<Q',copy,24,1)
            yield copy
            pack_into('<Q',copy,24,0)
            yield copy

if __name__=='__main__':
    data,expected=bytearray(),bytearray()
    alloc=[]
    heights=set()
    for cases,image in enumerate(inputs(),1):
        data+=pack('<Q',len(image))+image
        copy,sizes=snapshot(image)
        heights.add(unpack_from('<Q',copy,16)[0])
        expected+=copy
        alloc.extend(sizes)
    result=subprocess.check_output([sys.argv[1]],input=data)
    assert result==expected, next((i for i,(a,b) in enumerate(zip(result,expected)) if a!=b),len(result))
    print(dict(cases=cases,bytes=len(result),leaf=alloc.count(808),internal=alloc.count(904),
               heights=sorted(heights),sha256=hashlib.sha256(result).hexdigest()))
