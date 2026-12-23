"""Static projection of #115 decimal suffixes. MIT."""
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
image = Image(data)
ins = {}

def body(a):
    z = image.fdes[a]
    print(hex(a),hex(z),sha256(image.read(a,z-a)).hexdigest())
    for i in image.insns(a,z):
        ins[i.address] = i
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

def ref(a):
    i = ins[a]
    return a + i.size + i.operands[-1].mem.disp

def slot(a):
    address = ref(a)
    print(hex(address),image.reloc[address])
    return image.ptr(address)

body(0x1d75ea0)
assert imm(0x1d75ec6) == 0x1d75f69
assert slot(0x1d76185) == 0x5c52460
body(0x5c52460)
assert slot(0x5c5252a) == slot(0x1d760ba) == 0x945558
assert ref(0x5c524c8) == ref(0x1d76050)
assert ref(0x5c524d0) == ref(0x1d76058)
assert ref(0x5c52564) == ref(0x1d760f8)
assert ref(0x5c524f8) == ref(0x1d7607f)
high = struct.unpack('<4I',image.read(ref(0x1d76050),16))
bias = struct.unpack('<2d',image.read(ref(0x1d76058),16))
sign, = struct.unpack('<Q',image.read(ref(0x1d760f8),8))
step, = struct.unpack('<d',image.read(ref(0x1d7607f),8))
count = imm(0x1d76073)
table = image.read(0x945558,count*8)
powers = struct.unpack(f'<{count}d',table)
assert powers == tuple(float(10**i) for i in range(309))
assert step == powers[-1]
print('power table',count,sha256(table).hexdigest(),high,bias,sign,step)

def scaled(n,e,negative,flip=False):
    lanes = struct.unpack('<2d',struct.pack('<4I',n & 0xffffffff,high[0],n>>32,high[1]))
    v = (lanes[0]-bias[0]) + (lanes[1]-bias[1])
    while abs(e) >= count:
        if v == 0:
            break
        if e >= 0:
            return '14'
        v /= step
        e += imm(0x1d760a0)
    else:
        factor = powers[abs(e) ^ int(flip)]
        v = v / factor if e < 0 else v * factor
        if v == float('inf'):
            return '14'
    bits, = struct.unpack('<Q',struct.pack('<d',v))
    return f'FloatBits({bits ^ (sign if negative else 0)})'

def decimal(s,flip):
    start = s.index(b'.')+1
    if start == len(s):
        return str(imm(0x1d75ffa))
    n = int(s[:start-1].lstrip(b'-'))
    e = 0
    for j in range(start,len(s)):
        d = (s[j]+ins[0x1d75fa6].operands[1].mem.disp)%256
        if d >= imm(0x1d75faa):
            if j == start:
                return str(imm(0x1d7612e))
            if s[j] | imm(0x1d7601b) == imm(0x1d7601f):
                return f'Exponent({j})'
            break
        bound = imm(0x1d75f7a)
        if n <= bound or (n == bound+1 and d <= imm(0x1d75fbe)):
            n = 10*n+d
            e -= 1
    return scaled(n,e,s.startswith(b'-'),flip and e == -1)

def compare(cases,project):
    cases = sorted(cases)
    actual = subprocess.check_output([sys.argv[1]],text=True,
        input=''.join('2009'+s.hex()+'\n' for s in cases)).splitlines()
    changed = 0
    for s,got in zip(cases,actual,strict=True):
        assert got == project(s,False), (s,got,project(s,False))
        changed += got != project(s,True)
    assert changed
    print(DIGEST,'matched',len(actual),'of',len(cases),'mutation disagreements',changed)

if __name__ == '__main__':
    cases = set()
    for prefix in (b'0.',b'-7.',b'1844674407370955161.',b'-18446744073709551615.',b'1.0',b'18446744073709551615.99'):
        cases.add(prefix)
        cases.update(prefix+bytes([b]) for b in range(256))
    for k in range(660):
        for tail in (b'1',b'5',b'9999999999999999999999',b'18446744073709551615'):
            for prefix in (b'0.',b'-0.'):
                cases.add(prefix+b'0'*k+tail)
    compare(cases,decimal)
