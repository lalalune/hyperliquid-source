"""MIT. Recursive projection of #115 ignored container branches."""
import runpy
import subprocess
import sys
from pathlib import Path
from hashlib import sha256

probe = sys.argv.pop(1)
base = runpy.run_path(str(Path(__file__).resolve().parents[1]/'ignored-scalar/scalars.py'))
imm, space = base['imm'], base['space']
array, obj = imm(0x1d7592c), imm(0x1d75924)
assert {array, obj} == base['containers']
close = {array: imm(0x1d75918), obj: imm(0x1d7591e)}
comma, colon = imm(0x1d75912), imm(0x1d75a50)
assert imm(0x1d75997) == obj
assert imm(0x1d75946) == imm(0x1d75857) == 0x1d75a7a
assert imm(0x1d75974) == imm(0x1d75984) == 0x1d75997
assert imm(0x1d75976) == 0x1d75ae1
assert imm(0x1d759e4) == 0x1d75afc and imm(0x1d75a54) == 0x1d75b06
def slot(a):
    i = base['ins'][a]
    return i.address + i.size + i.operands[0].mem.disp
assert slot(0x1d759f7) == slot(0x1d75802) == 0x64e1328

def err(a):
    return 'E'+str(imm(a))

def value(s, closers):
    token = s.lstrip(space)
    scalar = base['project'](s, imm(0x1d75ad7))
    if scalar != 'other':
        return scalar
    k, tail = token[0], token[1:].lstrip(space)
    while True:
        if not tail:
            return err(0x1d75aa0 if k == array else 0x1d75ab4)
        if tail[0] == closers[k]:
            return str(len(s)-len(tail)+1)
        if k == obj:
            if tail[0] != imm(0x1d759e0):
                return err(0x1d75afc)
            key = base['project'](tail, imm(0x1d75ad7))
            if key.startswith('E'):
                return key
            tail = tail[int(key):].lstrip(space)
            if not tail:
                return err(0x1d75a7e)
            if tail[0] != colon:
                return err(0x1d75b06)
            tail = tail[1:]
        child = value(tail, closers)
        if child.startswith('E'):
            return child
        tail = tail[int(child):].lstrip(space)
        if not tail or tail[0] == closers[k]:
            continue
        if tail[0] != comma:
            return err(0x1d75ae1 if k == array else 0x1d75af5)
        tail = tail[1:].lstrip(space)
        if not tail:
            return err(0x1d75a7e if k == obj else 0x1d75a70)
        if tail[0] == closers[k]:
            return err(0x1d75afc if k == obj else 0x1d75b10)

cases = set()
for sample in [br' [ {}, [0, false], null, {"\ud800": []} ] ,',
               br'{"a": [true, 1e3], "a" : {"b":"\u0000"}}x',
               br'[{"a":[{"x":[]},{}]},[]]']:
    for i in range(len(sample)+1):
        cases.add(sample[:i])
        for b in range(256):
            cases.add(sample[:i]+bytes([b])+sample[i+1:])
            cases.add(sample[:i]+bytes([b]))
cases = sorted(cases)
payload = ''.join(s.hex()+'\n' for s in cases)
actual = subprocess.check_output([probe],input=payload,text=True).splitlines()
wrong = {array:close[obj], obj:close[array]}
changed = 0
for s,r in zip(cases, actual, strict=True):
    want = value(s,close)
    assert r == want, (s,r,want)
    changed += r != value(s,wrong)
assert changed
print('containers matched',len(cases),'input',sha256(payload.encode()).hexdigest(),
      'swapped closers differences',changed)
