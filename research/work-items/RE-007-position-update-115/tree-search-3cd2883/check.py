from struct import pack, pack_into, unpack_from
import subprocess, sys
from trace import decode, propagate

code=decode(0x3cd286e,0x3cd295d)
cases=bytearray()
expected=[]
def check(image,key):
    cases.extend(pack("<Q",key)+image)
    mem=image.copy()
    propagate(code,0x3cd286e,0x3cd2943,mem,r15=0,r14=key,rbx=64,rcx=99)
    tag,a,b,c,d,e=unpack_from("<6Q",mem,64)
    if tag:
        assert d==8
        expected.append((tag,a,b,c))
    else:
        assert (a,b,d)==(8,key,0)
        expected.append((tag,c,d,e if c else 0))

high=1<<63
check(bytearray(14336),high)
for n in range(12):
    for height in range(2):
        data=bytearray(14336)
        pack_into("<QQ",data,8,1024,height)
        def node(p,keys):
            pack_into("<H",data,p+0x322,len(keys))
            for i,k in enumerate(keys):
                pack_into("<Q",data,p+0x2c8+i*8,k)
        keys=[high-100+20*i for i in range(n)]
        node(1024,keys)
        if height:
            for i in range(n+1):
                child=2048+i*1024
                pack_into("<Q",data,1024+0x328+8*i,child)
                node(child,[high-116+20*i+j*2 for j in range(6)])
        for key in [0,2*high-1,*range(high-118,high+112)]:
            check(data,key)
out=subprocess.check_output([sys.argv[1]],input=cases).splitlines()
assert len(out)==len(expected)
for i,(actual,want) in enumerate(zip(out,expected)):
    got=tuple(map(int,actual.split()))
    assert got==want,(i,got,want)
print("cases",len(out),"occupied",sum(x[0] for x in expected),
      "internal hits",sum(x[2] for x in expected),"vacant",sum(not x[0] for x in expected))
