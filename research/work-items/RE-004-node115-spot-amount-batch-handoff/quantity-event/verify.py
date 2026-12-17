"""Join decoded update stores to the existing target table oracle."""
import hashlib
from pathlib import Path
import random
import runpy
import subprocess
import sys
from static_flow import decode, ops, run, mask

oracle = runpy.run_path(str(Path(__file__).resolve().parents[1]/'side-two-scalars/verify.py'))['oracle']
decode(0x2d301b0,0x2d3082e,False)

def operand(pc, n=-1):
    return ops[0x2d30000+pc][2][n][0]

assert operand(0x2be) == operand(0x37f) == 200 and operand(0x38f) == 418
sign = operand(0x2c9) & mask
assert sign == 1<<63 and operand(0x2d3) == ('r13',None,1,8)
assert [ops[0x2d30000+i][1] for i in (0x2db,0x2de,0x2e6,0x2ef,0x2f3)] == ['xor','test','cmovs','bt','jae']
assert operand(0x2f3) == 0x2d30419 and operand(0x42c) == 0x2d30eb0
assert operand(0x36e) == 0x2d30465 and operand(0x443) == 0x25f77a0
assert operand(0x46a) == ('r13',None,1,144) and operand(0x476) == 'rbp'
assert operand(0x479) == 0x2a81550 and ops[0x2d302ef][2] == [('rcx',8),('rax',8)]
gate = operand(0x2ea)
fallback = operand(0x2e1)
print('BT mask',hex(gate),'fallback',fallback,'sign',hex(sign))

def admitted(w):
    bit = (w ^ sign) if w & sign else fallback
    return (gate >> (bit % 64)) & 1

rng = random.Random(3908)
data, expected, visits = bytearray(), [], set()
stale = wrong_sign = wrong_width = 0
for j in range(4096):
    tag = [200,200,200,0,201,65535,199,419][j//128%8]
    word = ((j%128)//64)*sign + (rng.getrandbits(57)<<6) + j%64
    if j < 128:
        word = (j//64)*sign + j%64
    key = 9 if j>=128 and j%17==0 else 2
    pair = int(j>=128 and j%13==0)
    x,y = rng.randrange(256),rng.randrange(256)
    a,p,b,c = [rng.getrandbits(64) for _ in range(4)]
    if j%2: p = 0
    if j%3: b = c = 0
    delta = [1,mask,2**53+1,0,3][j%5]
    fixed = [2,mask,2**63,mask,1][j%5]
    row = [0,pair,a,rng.getrandbits(64),p,0,0,b,c,2 if j%23==0 else 0,1,x,y,418,2]
    data.extend((' '.join(map(str,[*row[1:13],delta,fixed,key,tag,word]))+'\n').encode())
    if key != 2:
        out = 'Missing'
    elif tag == 200 and not admitted(word):
        out = 'Bypassed'
    else:
        mem = {0x64e4ea8:0x4524e40,16:10000,24:1,1048:b,1056:c,10608:delta,10616:fixed}
        regs = dict(r13=0,rbp=1000,rsp=3000,r12=7,r15=key)
        run(0x2d3039a,0x2d30414,regs,mem,visits)
        old = oracle(row)
        row[7:9] = mem[1048],mem[1056]
        out = oracle(row)
        stale += old != out
    if key==2 and tag==200:
        wrong_sign += admitted(word) != ((gate >> (word%64))&1)
        wrong_width += admitted(word) != ((gate >> (word%32))&1 if word & sign else 0)
    expected.extend([out,out])
actual = subprocess.check_output([sys.argv[2]],input=data)
assert actual.decode().splitlines() == expected
for stop in ('Missing','Bypassed','TokenIndex','PairIndex','DecimalScale'):
    print(stop,expected.count(stop)//2)
assert stale and wrong_sign and wrong_width
print('controls stale, ignore sign, BT32',stale,wrong_sign,wrong_width)
print('matched 4096 sequences x 2 stores',*[hashlib.sha256(x).hexdigest() for x in (data,actual)])
