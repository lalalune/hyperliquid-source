"""Static entry result and collision paths in the run value scanner."""
import contextlib
import hashlib
import io
import json
import re
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as prev:
    prior = runpy.run_path(str(parent/'after-value/check.py'))
assert prev.getvalue() == (parent/'after-value/after.log').read_text(encoding="utf-8")
from settings import code, digest, img, span, imm, edge, slot
from lookup import groups, rels

print(digest, 'after-value replay equal')
catalogue = Path('research/catalogue/byte-coverage.json').read_text(encoding="utf-8")

def checked_body(lo, hi):
    prior['layout']['body'](lo, hi)
    rows = [json.loads(m) for m in re.findall(
        r'\{"id":"[^"]+-' + format(lo, 'x') + r'"[^{}]*\}', catalogue)]
    row, = [r for r in rows if r['start'] == lo and r['end'] == hi]
    raw = img.read(lo, hi-lo)
    assert row['target'] == 'node115' and row['raw_equal']
    assert row['raw_equal_bytes'] == len(raw)
    sha = row['target_body_sha256']
    assert hashlib.sha256(raw).hexdigest() == sha
    assert hashlib.sha256(raw[:-1]+bytes([raw[-1]^1])).hexdigest() != sha
    print(row['id'], len(raw), sha, 'last-bit mutation rejected')

checked_body(0x16688e0,0x1668a83)
span(0x16688e0,0x1668a83)
for lo, hi in [(0x1666cd3,0x1666ce5),(0x1666d10,0x1666d1d),
               (0x1666d66,0x1666d9b),(0x1666dde,0x1666de3)]:
    span(lo,hi)
for pc, dest in [(0x1666cdf,0x16688e0),(0x1668a78,0x16663d0)]:
    print(img.writer(slot(code[pc]),dest))
for pc, op, dest in [(0x166891c,'call',0x1665da0),(0x1668969,'je',0x1668a00),
                     (0x16689a5,'jne',0x16689cd),(0x16689cb,'je',0x1668a1c),
                     (0x16689f9,'jne',0x166898a),(0x1668a0a,'jne',0x1668a32),
                     (0x1668a17,'jmp',0x1668952),(0x1668a30,'jmp',0x1668a51),
                     (0x1668a3c,'je',0x1668a63),(0x1668a81,'jmp',0x1668a3e)]:
    edge(pc,op,dest)
cmp_slot = 0x166894f+code[0x1668948].disp
row, = [r for r in rels.splitlines() if r.startswith(f'{cmp_slot:016x} ')]
assert 'bcmp@GLIBC_2.2.5' in row and code[0x16689be].op_str == 'r15'
print(row)
assert code[0x16689a0].disp == code[0x1666d96].disp == -64
assert code[0x16689b3].disp == code[0x1666d91].disp == -72
assert code[0x1668a1c].disp == code[0x1666dde].disp == 8
assert imm(0x1668a29) == 0 and code[0x1668a42].op_str == 'qword ptr [rbx], rcx'
shift = imm(0x1668924)
width = imm(0x1668a13)
assert (shift,width) == (imm(0x1666d66),imm(0x1668a0f)) == (57,16)
stride = (1+code[0x166899c].operands[1].mem.scale)*code[0x16689a0].operands[0].mem.scale
assert stride == 72

def probe(ctrl, names, key, h):
    mask = len(ctrl)-1
    pos = h & mask
    for step in range(width,len(ctrl)+1,width):
        lanes = [(pos+j)&mask for j in range(width)]
        for i in lanes:
            if ctrl[i] == h >> shift and len(names[i]) == len(key) and names[i] == key:
                return -stride*i
        if any(ctrl[i] == 255 for i in lanes):
            return None
        pos = (pos+step)&mask
    raise ValueError('no terminating group in fixture')

# Synthetic 64-slot tables. Deliberately collide lengths, bytes and tags.
for name in groups['value']:
    key = name.encode()
    for start in range(64):
        for tag in (0,1,126,127):
            h = (tag << shift) | start
            a,b,c = [(start+k)&63 for k in (0,15,16)]
            ctrl = [128]*64
            ctrl[a] = ctrl[b] = ctrl[c] = tag
            ctrl[(c+1)&63] = 255
            names = {a:key[:-1],b:key[:-1]+b'!',c:key}
            assert probe(ctrl,names,key,h) == -stride*c
            ctrl[c] ^= 1
            assert probe(ctrl,names,key,h) is None
            ctrl[c] ^= 1
            ctrl[(start+1)&63] = 255
            assert probe(ctrl,names,key,h) is None
            names[b] = key
            assert probe(ctrl,names,key,h) == -stride*b
    print(name, '256 wrapped starts/tag pairs x 4 checks passed')
