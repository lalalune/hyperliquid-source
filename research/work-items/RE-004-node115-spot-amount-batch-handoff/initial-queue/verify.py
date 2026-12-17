import collections
import hashlib
from pathlib import Path
import random
import runpy
import struct
import subprocess
import sys

# Replay the unchanged converter oracle and reuse its decoded table results.
ref = runpy.run_path(str(Path(__file__).resolve().parents[1]/'side-two-scalars/verify.py'))
ops = ref['ops']
assert ops[0x2d2e398].operands[0].imm == 0x24b96e0
assert ops[0x2d2e2d4].operands[0].imm == 0x2a81550
assert ops[0x2d2e348].operands[1].imm == 712
for pc, disp in [(0x2d2e292,152),(0x2d2e2b3,160),(0x2d2e2bb,176),
                 (0x2d2e29e,184),(0x2d2e26a,196),(0x2d2e2ee,464),
                 (0x2d2e2f6,488),(0x2d2e305,496),(0x2d2e2e6,508)]:
    assert ops[pc].disp == disp
for pc, op in ops.items():
    if 0x2d2e35a <= pc < 0x2d2e434:
        print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str)

def imm(pc):
    return ops[pc].operands[-1].imm

def stamp(p, sec, ns):
    year = (p if p < 2**31 else p-2**32) >> imm(0x2d2e1a8)
    n = year-1
    days = (p >> 4) & imm(0x2d2e1e7)
    if year <= 0:
        cycles = ((-n*imm(0x2d2e1c5)) >> 39)+1
        n += 400*cycles
        days -= 146097*cycles
    centuries = n*imm(0x2d2e1fe) >> 37
    days += (n*imm(0x2d2e1f0) >> 2)-centuries+(centuries >> 2)-719163
    return max(0,(days*imm(0x2d2e229)+sec)*1000+(ns*imm(0x2d2e235) >> 50))

rng = random.Random(3908)
inputs, expected = [], []
counts = collections.Counter()
M = 2**64-1
Q = lambda *x: struct.pack('<'+'Q'*len(x),*x)
for j, original in enumerate(ref['rows']):
    row = original.copy()
    row[0] = 1
    row[5] = rng.getrandbits(64)
    p = [1970*8192+16,1969*8192+365*16,2000*8192+60*16,0x80000000,
         0x7fffffff,rng.getrandbits(32)][j%6]
    clock = [p,rng.getrandbits(32),rng.getrandbits(32)]
    seed = j%256
    seq = M if j%3==0 else rng.getrandbits(64)
    link = [0,42,M,M//10,(M-100000000)//10][j%5]
    inputs.append(' '.join(map(str,row+clock+[seed,seq,link])))
    answer = ref['oracle'](row)
    if not answer[0].isdigit():
        counts[answer] += 1
        expected.append(answer)
        continue
    present,price,a,b,c,interval = map(int,answer.split())
    deadline = bytes((seed+i)%256 for i in range(12))
    account = bytes((seed+2*i)%256 for i in range(20))
    ms = stamp(*clock)
    value = Q(*row[1:6],ms,0,0,1)+deadline+account
    item = Q(seq)+deadline+account
    early = bool(deadline[3]&128)
    counts['early' if early else 'late'] += 1
    heap = item+bytes(40) if early else bytes(40)+item
    slot = bytearray([165]*712)
    slot[:16] = Q(4,present)
    if present:
        slot[16:24] = Q(price)
    slot[56] = 2
    slot[64:104] = Q(a,b,c,interval,ms)
    slot[104:127] = account+bytes([value[34],value[32],value[33]])
    slot[128:136] = Q(1<<63)
    slot[152:192] = Q(seq)+struct.pack('<III',*clock)+account
    asset = '#'+str(min(M-100000000,10*link+1))
    expected.append(asset+' '+(value+heap+slot).hex())
raw = ('\n'.join(inputs)+'\n').encode()
out = subprocess.check_output([sys.argv[2]],input=raw)
got = out.decode().splitlines()
assert len(got)==len(expected)
for j,(x,y) in enumerate(zip(expected,got)):
    assert x==y,(j,x[:100],y[:100])
print('initial',len(got),dict(counts),hashlib.sha256(raw).hexdigest(),hashlib.sha256(out).hexdigest())
# Perturb the reference layout independently of the Rust driver.
for name in ('terminal signal','deadline as journal clock','zero counter'):
    failed = 0
    for answer, actual in zip(expected,got):
        if ' ' not in answer:
            continue
        key, data = answer.split()
        buf = bytearray.fromhex(data)
        if name == 'terminal signal':
            buf[184+128] |= 2
        elif name == 'deadline as journal clock':
            buf[184+160:184+172] = buf[72:84]
        else:
            buf[64] = 0
        failed += key+' '+buf.hex() != actual
    assert failed == counts['early']+counts['late'] > 0
    print('control',name,failed)
