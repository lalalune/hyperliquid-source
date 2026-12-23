"""Static literal dispatch projection, including the signed offset table."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST, collect

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
import struct

image = Image(data)
ins = {}
for a, z in [(0x1f5ab90, 0x1f5c340), (0x1d76fd0, 0x1d772d7)]:
    assert image.fdes[a] == z
    print(hex(a), hex(z), sha256(image.read(a,z-a)).hexdigest())
    for i in image.insns(a,z):
        if a == 0x1d76fd0 or i.address in (0x1f5be96,0x1f5abbe,0x1f5beae):
            ins[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

assert imm(0x1f5be96) == 0x1d76fd0
table = 0x1d7700e + ins[0x1d77007].operands[1].mem.disp
base = -ins[0x1d76ffa].operands[1].mem.disp
raw = image.read(table, 4*(1+imm(0x1d76ffe)))
print(hex(table),raw.hex())
jump = {base+k: table+x for k,(x,) in enumerate(struct.iter_unpack("<i",raw))}
words = {}
for start, tag in [(0x1d77018,0x1d770a5),(0x1d77117,0x1d77183),(0x1d7718b,0x1d771e3)]:
    b, = [k for k,v in jump.items() if v == start]
    tail = bytes(imm(a) for a,i in ins.items() if start <= a < tag and
                 i.mnemonic == 'cmp' and i.op_str.startswith(('r10b,','al,')))
    words[b] = (bytes([b])+tail, {0:'Bool(false)',256:'Bool(true)',7:'Null'}[imm(tag)])
print(words)
assert set(jump.values()) == {0x1d77272,0x1d77256,0x1d7724d,0x1d77018,0x1d77117,0x1d7718b}
def project(s, flip):
    b = s[0]
    if b in words:
        word, result = words[b]
        for i in range(1,len(word)):
            if i >= len(s):
                return str(imm(0x1d771f5))
            if s[i] != word[i]:
                return str(imm(0x1d77243)^flip)
        return result
    if jump.get(b) in (0x1d77256,0x1d7724d):
        return str(imm(0x1f5beae))
    if (imm(0x1f5abbe) >> b) & 1:
        return '5'
    if b == imm(0x1d770b0):
        return 'StringReader'
    if b == imm(0x1d7720a) or (b+imm(0x1d77272))%256 < imm(0x1d77276):
        return 'NumberReader'
    return str(imm(0x1d772a8))

cases = [bytes([b]) for b in range(256)]
for word,_ in words.values():
    for k in range(1,len(word)+1):
        cases.append(word[:k])
        cases.extend(word[:k]+bytes([b])+word[k+1:] for b in range(256))
actual = subprocess.check_output([sys.argv[1]],text=True,
    input=''.join('200a'+s.hex()+'\n' for s in cases)).splitlines()
changed = 0
for s,got in zip(cases,actual,strict=True):
    assert got == project(s,0), (s,got,project(s,0))
    changed += got != project(s,1)
assert changed == 2550
print(DIGEST, 'matched',len(actual),'of',len(cases),dict(Counter(actual)))
print('identifier code bit flip disagreements',changed)
