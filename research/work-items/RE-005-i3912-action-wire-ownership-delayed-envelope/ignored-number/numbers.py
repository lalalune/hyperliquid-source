"""MIT. Derive ignored number grammar from Linux #115 branch operands."""
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import DIGEST, Image

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
image = Image(data)
ins = {}
for start in [0x1f5ab90, 0x1d75560, 0x1d76510]:
    end = image.fdes[start]
    print("FDE", hex(start), hex(end), sha256(image.read(start,end-start)).hexdigest())
    for i in image.insns(start,end):
        ins[i.address] = i
        if start != 0x1f5ab90 or 0x1f5af60 <= i.address < 0x1f5afdd:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

assert imm(0x1f5afca) == 0x1d75560 and imm(0x1d75819) == 0x1d76510
assert imm(0x1d75621) == 0x1d75816
assert imm(0x1d76547) == imm(0x1d76745) == 13
assert imm(0x1d76552) == 0x1d75420 and imm(0x1d76750) == 0x1d77b20
assert imm(0x1d765c3) == imm(0x1d765cd) == 0x1d76547
assert all(imm(a)==0x1d76745 for a in (0x1d7651f,0x1d76560,0x1d76671,0x1d7668c,0x1d766e7,0x1d766fe))
space = bytes(i for i in range(64) if imm(0x1d75595)>>i&1)
zero = imm(0x1d76534)
assert zero == -ins[0x1d7580a].operands[1].mem.disp
assert all((-imm(a)&255)==zero for a in [0x1d76541,0x1d76575,0x1d765c9,0x1d76684,
                                         0x1d766b6,0x1d766f6,0x1d76719])
count = imm(0x1d7580e)
assert count == imm(0x1d765fb)
assert all(imm(a)+1==count for a in [0x1d76543,0x1d76579,0x1d765cb,0x1d76688,
                                      0x1d766b9,0x1d766fa,0x1d7671c])
digits = bytes(range(zero,zero+count))
assert digits[1:] == bytes(range(-imm(0x1d7655c)&255,(-imm(0x1d7655c)&255)+1+imm(0x1d7655e)))
minus = bytes([imm(0x1d7560a)])
dot = bytes([imm(0x1d765af)])
exp = bytes([imm(0x1d7659d),imm(0x1d765a6)])
assert bytes(i for i in range(256) if i|imm(0x1d76609)==imm(0x1d7660d)) == exp[::-1]
signs = bytes([imm(0x1d76659),imm(0x1d7665e)])
print(space,digits,minus,dot,exp,signs)

def grammar(markers):
    digit = b'['+digits+b']'
    return re.compile(re.escape(minus)+b'?(?:'+digits[:1]+b'(?!'+digit+b')|['+
                      digits[1:]+b']'+digit+b'*+)(?:'+re.escape(dot)+digit+
                      b'++)?+(?:['+markers+b']['+signs+b']?'+digit+b'++)?+')

def expected(s, pattern):
    token = s.lstrip(space)
    if not token or token[0] not in digits+minus:
        return 'other'
    m = pattern.match(token)
    if not m or token[m.end():m.end()+1] in (dot,exp[:1],exp[1:]):
        # A second marker belongs to the suffix if that stage already ran.
        if not m:
            return 'E13'
        prefix = m.group()
        if not any(c in prefix for c in exp) and (token[m.end():m.end()+1]!=dot or dot not in prefix):
            return 'E13'
    return str(len(s)-len(token)+m.end())

cases = []
for prefix in (b'',b'-',b'0',b'-0',b'1',b'19',b'0.',b'1.2',b'1e',b'1E+',
               b'1e-',b'1.2e',b'1.2E-',b'1.2E+4',b'1e33'):
    for middle in [b'']+[bytes([i]) for i in range(256)]:
        for tail in (b'',b'2}',b'.3E+4,'):
            cases.append(b' \r\n\t'+prefix+middle+tail)
cases.extend([b'9'*4096+b',',b'-0.'+b'1'*4096+b'E-'+b'7'*4096+b']',b'1e9999'])
payload = ''.join(s.hex()+'\n' for s in cases)
actual = subprocess.check_output([sys.argv[1]], input=payload, text=True).splitlines()
pattern = grammar(exp)
mutant = grammar(exp[:1])
changed = 0
for s,got in zip(cases,actual,strict=True):
    want = expected(s,pattern)
    assert got == want,(s,got,want)
    changed += got != expected(s,mutant)
assert changed
print('matched',len(cases),'of',len(actual),'input',sha256(payload.encode()).hexdigest(),
      'upper E removed disagreements',changed)
