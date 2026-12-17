import hashlib
import random
import struct
import subprocess
import sys
from static_flow import decode, run, ops, mask

decode(0x24cd630,0x24cd74b,sys.argv[2]=='0')
decode(0x2d301b0,0x2d3082e,False)
assert ops[0x2d3027f][2][0][0] == 0x24cd630
rng = random.Random(3908)
lines, expected, visits = [],bytearray(),set()
hits = splits = physical = 0
for j in range(6144):
    cap = rng.choice([1,2,3,5,8,13,32,63,64])
    head = rng.randrange(cap)
    n = rng.randrange(cap+1)
    keys = sorted(rng.choices([0,1,2**63,mask],k=n) if j%3==0 else
                  (rng.getrandbits(64) for _ in range(n)))
    key = rng.choice(keys) if n and j%2 else rng.getrandbits(64)
    lines.append(' '.join(map(str,[cap,head,key,*keys]))+'\n')
    splits += head+n > cap
    mem = {0:cap,8:10000,16:head,24:n,32:key}
    for i,k in enumerate(keys):
        mem[10000+112*((head+i)%cap)] = k
    regs = dict(rdi=0,rsi=32)
    run(0x24cd630,None,regs,mem,visits)
    miss, pos = regs['rax'] & 1, regs['rdx']
    expected.extend([miss,pos])
    regs['r14'] = 0
    run(0x2d30284,0x2d3062e if miss else 0x2d302b9,regs,mem,visits)
    if not miss:
        hits += 1
        physical += regs['rbp'] != 10008+pos*112
        assert keys[pos] == key
        mem.update({regs['rbp']+48:pos*0x0101010101010101,
                    regs['rbp']+56:pos*0x0101010101010101,
                    20000+16:30000,20000+24:1,30608:3,30616:5})
        regs.update(r13=20000,rsp=40000,r12=7,r15=9)
        run(0x2d3039a,0x2d30414,regs,mem,visits)
    for i,k in enumerate(keys):
        v = bytearray([i]*104)
        addr = 10008+112*((head+i)%cap)
        if addr+48 in mem:
            struct.pack_into('<QQ',v,48,mem[addr+48],mem[addr+56])
        expected.extend(struct.pack('<Q',k)+v)
data = ''.join(lines).encode()
actual = subprocess.check_output([sys.argv[1]],input=data)
assert actual == expected
print('hits',hits,'split',splits,'control unadjusted logical offset',physical)
print('matched 6144/6144',*[hashlib.sha256(x).hexdigest() for x in (data,actual)])
