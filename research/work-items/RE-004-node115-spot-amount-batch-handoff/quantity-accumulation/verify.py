import hashlib
import random
import struct
import subprocess
import sys
from static_flow import decode, ops, run, mask

decode(0x2d301b0, 0x2d3082e, sys.argv[2]=='0')
assert ops[0x2d30479][2][0][0] == 0x2a81550
assert ops[0x2d3038f][2][1][0] == 418
assert ops[0x2d30640][2][-1][0] == 648
rng = random.Random(3908)
data, expected = bytearray(), bytearray()
visited = set()
changed = wraps = swapped = 0
wrapping = 0
edge = [0,1,2,2**63-1,2**63,mask-1,mask]
for j in range(4096):
    n = j%9
    old = rng.choice(edge), rng.choice(edge)
    key = rng.getrandbits(64)
    value = bytearray(rng.randbytes(104))
    struct.pack_into('<QQ',value,48,*old)
    data.append(n)
    data.extend(value)
    mem = {0x64e4ea8:0x4524e40,16:10000,24:n,1048:old[0],1056:old[1]}
    totals = [0,0]
    same = True
    for k in range(n):
        row = bytearray(rng.randbytes(648))
        a,b = (rng.choice(edge) for _ in range(2))
        if j%5 == 0:
            a,b = 1,2
        fields = [key ^ int(j%4==1 and k==n-1), a,b]
        same &= fields[0] == key
        totals = [(x+y) & mask for x,y in zip(totals,fields[1:])]
        struct.pack_into('<QQQ',row,600,*fields)
        for i,x in enumerate(fields):
            mem[10600+k*648+i*8] = x
        data.extend(row)
    regs = dict(r13=0,rbp=1000,rsp=3000,r12=7,r15=9)
    run(0x2d3039a,0x2d30414,regs,mem,visited)
    new = mem[1048],mem[1056]
    mutant = tuple((x+y) & mask for x,y in zip(totals,old)) if same and 0 < totals[0] <= totals[1] else old
    wrapping += mutant != new
    changed += new != old
    swapped += new[0] != new[1] and new != old
    wraps += any(y == mask and x < mask for x,y in zip(old,new))
    struct.pack_into('<QQ',value,48,*new)
    expected.extend(value)
for pc in (0x2d306cd,0x2d30728,0x2d30767,0x2d30789,0x2d303dd,0x2d30759):
    assert pc in visited
print('visited',len(visited),'changed',changed,'reached max',wraps)
actual = subprocess.check_output([sys.argv[1]],input=data)
assert actual == expected and changed and swapped
assert wrapping
print("control wrapping adds",wrapping)
print('control omit updates',changed,'swap changed destinations',swapped)
print('matched 4096/4096 input/output',*[hashlib.sha256(x).hexdigest() for x in (data,actual)])
