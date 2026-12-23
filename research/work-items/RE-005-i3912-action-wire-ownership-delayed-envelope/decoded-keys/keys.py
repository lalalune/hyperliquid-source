"""MIT. Static DelayedAction key call and dispatch comparison."""
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'string-escapes'))
from compare import image, body, ins, slot, imm, project
from check import collect

collect(image)
body(0x1f5ab90)
assert slot(0x1f5acff) == slot(0x1d770e0) == 0x5c56b60
assert imm(0x1f5ad05) == 2 and imm(0x1f5ad15) == 0x1f5b6a8
keys = []
for index, branch in enumerate([0x1f5ae2c,0x1f5adc9,0x1f5ad52,0x1f5b086,0x1f5b0de,0x1f5aeda]):
    a = 0x643b200 + 16*index
    n = int.from_bytes(image.read(a+8,8),'little')
    key = image.read(image.ptr(a),n)
    load = ins[imm(branch)]
    assert load.address > branch and load.mnemonic == 'lea'
    assert image.read(load.address+load.size+load.operands[1].mem.disp,n) == key
    print(hex(a),key,hex(branch),hex(load.address))
    keys.append(key)

rows = []
def add(first, second, suffix):
    # Valid Unicode escapes in this corpus encode ASCII. Use an independent
    # JSON decoder for these, and the ELF projection for simple escapes/errors.
    trace = ''
    def record(outcome):
        rows.append((b'{'+first+b':0,'+second+suffix, trace+'/'+outcome))
    seen = set()
    for token in (first, second):
        if b'\\u' in token:
            name = json.loads(token).encode()
        else:
            result = project(token)
            if result.startswith('E'):
                return record('K'+result[1:])
            name = bytes.fromhex(result.split('/')[2])
        tag = keys.index(name) if name in keys else 6
        if tag != 6 and tag in seen:
            return record('D'+str(tag))
        if trace and not suffix.startswith(b':'):
            return record('S'+str(imm(0x1f5be63 if suffix else 0x1f5be14)))
        seen.add(tag)
        trace += str(tag)
    return record('T3')

for key in keys:
    plain = b'"'+key+b'"'
    for mask in range(1<<len(key)):
        token = b'"'+b''.join(b'\\u%04x'%b if mask>>i&1 else bytes([b])
                              for i,b in enumerate(key))+b'"'
        for first,second,suffix in [(plain,token,b''),(token,plain,b'?')]:
            add(first,second,suffix)
    first = plain
    for b in range(256):
        if b == ord('u'):
            continue
        second = b'"'+key+b'\\'+bytes([b])+b'"'
        suffix = b'?'
        add(first,second,suffix)
    first = second = b'"\\u0058'+key+b'"'
    suffix = b':0'+b''.join(b',"'+k+b'":0' for k in keys)+b'}end'
    rows.append((b'{'+first+b':0,'+second+suffix,'66012345/T3'))

data = ''.join(s.hex()+'\n' for s,_ in rows)
actual = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
for (s,want),got in zip(rows,actual,strict=True):
    assert want == got,(s,want,got)
wrong = sum('/D' in got for got in actual)
assert wrong > 0
print('matched',len(rows),'of',len(actual),'input',sha256(data.encode()).hexdigest(),
      'colon-before-duplicate disagreements',wrong)
