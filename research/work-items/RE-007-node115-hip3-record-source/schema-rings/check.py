"""Static call chain and independent logical-index oracle."""
from pathlib import Path
from struct import pack
import hashlib, runpy, subprocess, sys

s = runpy.run_path(str(Path(__file__).parents[1]/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
for a in (0x2bc1520,0x2ce9520,0x2cea800,0x2d578d0,0x220ad20,0x2255a40,
          0x227d5c0,0x22985f0,0x2293fe0,0x25e7940,0x25e9c70):
    ins.update(s['body'](image,ends,a,ends[a]))
for site,target in [(0x2bc175a,0x2ce9520),(0x2bc1772,0x2cea800),
                    (0x2cea83c,0x2d578d0),(0x2d5799c,0x2255a40),
                    (0x2ce9627,0x220ad20),(0x220adb7,0x25e7940),
                    (0x220aed9,0x227d5c0),(0x227d644,0x25e7940),
                    (0x227d689,0x22985f0),(0x227d6a2,0x2293fe0),
                    (0x22986c8,0x25e9c70),(0x22940b8,0x25e9c70)]:
    assert ins[site].mnemonic in ('call','jmp') and ins[site].operands[0].imm == target
def imm(a):
    return ins[a].operands[-1].imm
def label(a):
    i = ins[a]
    va = a+i.size+i.disp
    b = image.get(va,imm(a+i.size))
    print(hex(va),b.hex(),b)
    return b
key = label(0x2ce953e)
assert key == b'asset_to_oi_cap' and label(0x2cea811)==b'sub_deployers'
assert ins[0x2bc1750].disp==48 and imm(0x2bc1765)==80
assert imm(0x2ce95d9)==imm(0x220ad4c)==4 and imm(0x2d57942)==imm(0x2255a6c)==5
assert ins[0x220aea7].disp==ins[0x2255c0f].disp==8
assert imm(0x227d63f)==2 and imm(0x227d5ef)==2
assert [imm(a) for a in (0x25e7959,0x25e794e,0x25e7957,0x25e795f)]==[16,65536,221,144]
markers = [imm(a) for a in (0x25e9dc8,0x25e9cef,0x25e9d1c,0x25e9d41)]
assert markers==[204,205,206,207]
def uint(x):
    if x<128:
        return bytes([x])
    for marker,n in zip(markers,(1,2,4,8)):
        if x.bit_length()<=8*n:
            return bytes([marker])+x.to_bytes(n,'big')
values = [0,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]
inputs, expected = bytearray(), bytearray()
cases = wrapped = swapped = 0
def case(n,h,k):
    global cases,wrapped,swapped
    schema = bytearray(112)
    schema[:8] = pack('<Q',n)
    schema[48:80] = pack('<4Q',n,8,h,k)
    schema[80:] = pack('<4Q',n,16,n-1-h%n if n else 0,k)
    inputs.extend(schema)
    pairs = [(values[j%10],values[-1-j%10]) for j in range(n)]
    other = [pack('<4Q',j,j+1,j+2,j+3) for j in range(n)]
    inputs.extend(b''.join(pack('<QQ',*p) for p in pairs))
    inputs.extend(b''.join(other))
    items = [pairs[(h+j)%n] for j in range(k)]
    prefix = bytes([144+k]) if k<16 else pack('>BH',220,k) if k<65536 else pack('>BI',221,k)
    out = prefix+b''.join(b'\x92'+uint(x)+uint(y) for x,y in items)
    expected.extend(out+bytes([160+len(key)])+key+out)
    expected.extend(b''.join(other[(n-1-h+j)%n] for j in range(k)))
    wrapped += items!=pairs[h%n:h%n+k] if n else 0
    swapped += any(x!=y for x,y in items)
    cases += 1
case(0,0,0)
for n in range(1,13):
    for h in range(2*n):
        for k in range(n+1):
            case(n,h,k)
for n in (15,16,65535,65536):
    case(n,n-1,n)
actual = subprocess.check_output([sys.argv[1]],input=inputs)
assert actual==expected and wrapped and swapped
print('inputs',hashlib.sha256(inputs).hexdigest(),'output',hashlib.sha256(actual).hexdigest())
print('cases',cases,'bytes',len(actual),'lost wrap',wrapped,'swapped words',swapped)
