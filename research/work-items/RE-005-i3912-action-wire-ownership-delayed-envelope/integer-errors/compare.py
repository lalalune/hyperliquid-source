from collections import Counter
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
import struct

image = Image(data)
ins = {}
for a,z in [(0x1d76fd0,0x1d772d7),(0x1d76380,0x1d76506),(0x1d75ea0,0x1d761e2)]:
    assert image.fdes[a] == z
    print(hex(a),hex(z),sha256(image.read(a,z-a)).hexdigest())
    for i in image.insns(a,z):
        ins[i.address] = i
        if a == 0x1d76fd0 and i.address not in (0x1d7720a,0x1d77216,0x1d7722b,
                0x1d7722d,0x1d77232,0x1d77290,0x1d77295,0x1d7729a):
            continue
        if a == 0x1d75ea0 and i.address >= 0x1d75f69 and not (
                0x1d76008 <= i.address < 0x1d76012 or 0x1d76165 <= i.address < 0x1d7616e):
            continue
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

def constant(a):
    i = ins[a]
    va = a + i.size + i.operands[1].mem.disp
    raw = image.read(va,16)
    print(hex(va),raw.hex())
    return raw

assert imm(0x1d7722d) == imm(0x1d77295) == 0x1d76380
assert imm(0x1d7649a) == 0x1d75ea0
assert imm(0x1d75f05) == 1 and imm(0x1d76008) == 2
high = struct.unpack('<4I',constant(0x1d75f27))
bias = struct.unpack('<2d',constant(0x1d75f2f))
mask = (1<<64)-1
sign = imm(0x1d75f48) & mask

def converted(n):
    lanes = struct.unpack('<2d',struct.pack('<4I',n & 0xffffffff,high[0],n>>32,high[1]))
    v = (lanes[0]-bias[0]) + (lanes[1]-bias[1])
    return struct.unpack('<Q',struct.pack('<d',v))[0] | sign

def project(s,flip):
    neg = s[0] == imm(0x1d7720a)
    j = int(neg)
    if j == len(s):
        return str(imm(0x1d764a8))
    zero = imm(0x1d763a9)
    if s[j] == zero:
        if len(s)>j+1 and (s[j+1]+imm(0x1d763bc))%256 < imm(0x1d763be):
            return str(imm(0x1d763c6))
    elif (s[j]-zero-1)%256 >= imm(0x1d763e8):
        return str(imm(0x1d764ee))
    n = s[j]-zero
    j += 1
    while j < len(s):
        d = (s[j]+imm(0x1d7644b))%256
        if d >= imm(0x1d7644f):
            break
        bound = imm(0x1d763f2)
        if n > bound and (n != bound+1 or d > (imm(0x1d7645f)^flip)):
            return f'LongInteger({j})'
        n = n*10+d
        j += 1
    if j < len(s):
        if s[j] == imm(0x1d75ec3):
            return f'Fraction({j})'
        if s[j] in (imm(0x1d75ecc),imm(0x1d75ed1)):
            return f'Exponent({j})'
    if not neg:
        return f'Unsigned({n})'
    r = (-n)&mask
    if r & sign:
        return f'Signed({r-(1<<64)})'
    return f'FloatBits({converted(n)})'

cases = {b'-'}
for prefix in (b'-',b'0',b'-0',b'1',b'-9',b'1844674407370955161',b'-1844674407370955161'):
    cases.update(prefix+bytes([b]) for b in range(256))
for center in (0,1<<63,mask,10**20):
    for n in range(max(0,center-1030),center+1031):
        for prefix in (b'',b'-'):
            cases.add(prefix+str(n).encode())
cases = sorted(cases)
actual = subprocess.check_output([sys.argv[1]],text=True,
    input=''.join('2009'+s.hex()+'\n' for s in cases)).splitlines()
changed = 0
for s,got in zip(cases,actual,strict=True):
    assert got == project(s,0), (s,got,project(s,0))
    changed += got != project(s,1)
assert changed == 2
print(DIGEST,'matched',len(actual),'of',len(cases),dict(Counter(x.split('(')[0] for x in actual)))
print('last digit threshold bit flip disagreements',changed)
