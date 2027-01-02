from pathlib import Path
import itertools, runpy, struct, subprocess, sys
from collections import Counter

family = Path(__file__).resolve().parents[1]
n = runpy.run_path(str(family/'tag95-native/check.py'))
tag = runpy.run_path(str(family/'tag95/replay.py'))
store, items, sha = (n[k] for k in ('store','items','sha'))
h, r = n['h'], n['r']
data, expected, counts = bytearray(), bytearray(), Counter()

def encode(image, slot, body, kind, rows):
    arg = bytes([slot])+body[:20]
    if slot == 2:
        words, packet = store(image,kind,rows)
        return struct.pack('<4Q',*words), arg+packet
    return struct.pack('<Q',(1<<63)+1+slot)+body,arg

def pair(x,y,a,b,u=1,v=2,left=None,right=None):
    image = bytearray(512)
    l,p = encode(image,x,a,u,left if left is not None else items(5))
    t,q = encode(image,y,b,v,right if right is not None else items(5))
    ok, called = tag['decide'](l,t,0)
    if called:
        words = struct.unpack('<8Q',l+t)
        states, answer = h['evaluate'](h['t'],h['start'],words,0,set())
        if states:
            result = r['decide'](n['code'],states[:9],states[9:],image,set())
            if not (result in (0,1)):
                raise AssertionError()
            _,answer = h['evaluate'](h['t'],h['start'],words,result,set())
        ok, _ = tag['decide'](l,t,answer)
    data.extend(p+q)
    expected.append(ok)
    counts[called,ok]+=1

body = bytes(range(24))
for x,y,j in itertools.product(range(6),range(6),range(25)):
    other = bytearray(body)
    if j<24:
        other[j] ^= 128
    pair(x,y,body,other)
for u,v,left,right in n['cases']():
    pair(2,2,body,body,u,v,left,right)
actual = subprocess.check_output([n['tmp']/'pairs'],input=data)
if not (actual == expected):
    raise AssertionError()
print('payload',len(actual),counts,sha(data),sha(actual))
for pos in (42*24,42*24+21,42*24+22):
    bad = bytearray(data)
    bad[pos] ^= 1
    changed = subprocess.check_output([n['tmp']/'pairs'],input=bad)
    if not (changed != expected):
        raise AssertionError()
    print('detected input flip',pos)
# Success reaches the lookup with the same stack record as the mismatch drop.
for start,end,callee in [(0x5378715,0x5378722,0x4d3bbe0),(0x5379d60,0x5379d6a,0x53dbda0)]:
    ins = list(tag['md'].disasm(bytes(tag['b'][start-4096:end-4096]),start))
    for i in ins:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    if not (ins[0].mnemonic=='lea' and ins[0].op_str=='rdi, [rsp + 8]'):
        raise AssertionError()
    if not (ins[-1].mnemonic=='call' and ins[-1].operands[0].imm==callee):
        raise AssertionError()
