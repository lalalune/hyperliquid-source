"""Static #115 slice string projection. MIT."""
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

body(0x1d76fd0)
assert slot(0x1d770e0) == 0x5c56b60
body(0x5c56b60)
for a, dest in [(0x5c56bbf,0x5c567c0),(0x5c568ea,0x5c569e0),(0x5c56baa,0x5c55f50)]:
    assert imm(a) == dest
    body(dest)
assert imm(0x5c56ba2) == 1
assert imm(0x5c56cd2) == imm(0x1d770e6) == 2 and imm(0x1d77105) == 5
quote,slash,limit = map(imm,[0x5c567e9,0x5c567f2,0x5c567fb])
assert (quote,slash,limit) == (imm(0x5c56a05),imm(0x5c56a0a),imm(0x5c56a0f))
assert quote == imm(0x5c56c57) == imm(0x1d770b0) and slash == imm(0x5c56be3)
table = ref(0x5c55f86)
raw = image.read(table,4*(1+imm(0x5c55f7d)))
print(hex(table),raw.hex())
esc = {}
for k,(delta,) in enumerate(struct.iter_unpack('<i',raw)):
    a = table+delta
    if a == 0x5c560e1:
        continue
    key = k-imm(0x5c55f7a)
    if a == 0x5c560f6:
        unicode_key = key
    else:
        esc[key] = next(imm(p) for p,i in ins.items() if a<=p<=0x5c56080 and
                        i.op_str.startswith('byte ptr [rax + r14],'))
print(esc,unicode_key)
assert len(esc)==8 and unicode_key==117
assert imm(0x5c56099) == imm(0x5c56d06)
mask = (1<<64)-1
def scan(s,i):
    def stop(b):
        return b in (quote,slash) or b<limit
    if i==len(s) or stop(s[i]):
        return i
    i+=1
    while i+8<=len(s):
        w=int.from_bytes(s[i:i+8],'little')
        hit = ((w+imm(0x5c56837)) | ((w^imm(0x5c56841))+imm(0x5c56804)) |
               ((w^imm(0x5c5684b))+imm(0x5c56804))) & ~w & imm(0x5c5686f) & mask
        if hit:
            return i+((hit & -hit).bit_length()-1)//8
        i+=8
    return next((j for j in range(i,len(s)) if stop(s[j])),len(s))

def project(s,flip=False,unicode=None):
    i=1
    out=bytearray()
    while True:
        j=scan(s,i)
        if j==len(s):
            return 'E'+str(imm(0x5c56d06))
        if s[j]==quote:
            tag=imm(0x5c56cb9 if out else 0x5c56cf5)
            return f'{tag}/{j+1}/'+(out+s[i:j]).hex()
        if s[j]!=slash:
            return 'E'+str(imm(0x5c56d18))
        out.extend(s[i:j])
        if j+1==len(s):
            return 'E'+str(imm(0x5c56099))
        key=s[j+1]
        i=j+2
        if key==unicode_key:
            if unicode is None:
                return f'3/{i}/'+out.hex()
            result=unicode(s,i,out)
            if isinstance(result,str):
                return result
            i=result
        elif key in esc:
            out.append(esc[key]^flip)
        else:
            return 'E'+str(imm(0x5c560e1))

def compare(cases,oracle):
    actual=subprocess.check_output([sys.argv[1]],text=True,
        input=''.join('200a'+s.hex()+'\n' for s in cases)).splitlines()
    changed=0
    for s,got in zip(cases,actual,strict=True):
        assert got==oracle(s,False),(s,got,oracle(s,False))
        changed+=got!=oracle(s,True)
    assert changed
    print(DIGEST,dict(matched=len(actual),total=len(cases),mutation_disagreements=changed))

if __name__=='__main__':
    cases=[b'"'+b'a'*n+p+bytes([b])+tail for n in range(18)
           for p in (b'',b'\\',b'\\tZ\\') for b in range(256)
           for tail in (b'',b'abcdefghi"\x00')]
    cases.extend([b'"',b'"\\',b'"a\\n\\',b'"\\n\\u00'])
    compare(cases,project)
