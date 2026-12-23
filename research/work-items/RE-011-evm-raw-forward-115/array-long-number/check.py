"""Static overflow path, array input through final floating value/error."""
from pathlib import Path
import runpy
import struct
import re
import hashlib

here = Path(__file__).resolve().parent
fraction = runpy.run_path(str(here.parent/'array-fraction-scale/check.py'))
common = fraction['common']
image = common['image']
common['inspect_target']([
    (0x1700040,0x17001c7,'0f0a6e5198b3c70119cc805ab2e1e6bd9123cd124c71703ac58d3d7abc7b8827'),
    (0x5c51b90,0x5c51d67,'3863a8513b9eb1c0f655ac98d57bd7e814e9b2bd3b375c56f442e023d6d004df'),
    (0x5c50e60,0x5c5111a,'76ee7f620cd55ba4b22a219e296bff9da28410203ee2afc05d7bcc65a84e94a2'),
],0x170582a,{0x64e1340:0x5c51b90,0x64e1338:0x5c52460,0x64e1330:0x945558,
             0x64df520:0x1681da0,0x64df848:0x1681e40})
table = fraction['powers']()
for va, op, target in [(0x170012c,'ff15',0x64e1340),(0x5c51c46,'e8',0x5c515f0),
                       (0x5c51d26,'e8',0x5c50e60),(0x5c51d47,'e8',0x5c52670),
                       (0x5c50f6c,'e9',0x5c515f0),(0x5c51072,'e8',0x5c50df0),
                       (0x5c510a4,'ff25',0x64e1338),(0x5c510c3,'e8',0x5c52670)]:
    size = len(op)//2
    assert image[va-4096:va-4096+size].hex() == op
    assert va+size+4+struct.unpack_from('<i',image,va-4096+size)[0] == target
    print(hex(va), op, hex(target))
limit = struct.unpack_from('<Q',image,0x5c50e9a-4096)[0]+1
assert limit == (2**64-1)//10 and image[0x5c50ef1-4096] == 5


def project(s):
    match = re.match(rb'-?([0-9]+)',s)
    digits = match[1]
    i = match.end()
    # Only lengths 19 or 20 can be the longest admissible prefix here.
    k = 19 if int(digits[:20]) >= 2**64 else 20
    assert len(digits) > k
    n, power = int(digits[:k]), len(digits)-k
    if s[i:i+1] == b'.':
        i += 1
        tail = re.match(rb'[0-9]*',s[i:])[0]
        if not tail:
            return f'{i} current {5 if i == len(s) else 13}'
        if n == limit and tail[0] <= 53:
            n = int(digits[:k]+tail[:1])
            power -= 1
        i += len(tail)
    if s[i:i+1].lower() == b'e':
        i += 1
        sign = s[i:i+1]
        i += sign in (b'+',b'-')
        exp = re.match(rb'[0-9]*',s[i:])[0]
        if not exp:
            return f'{i} peek 5' if i == len(s) else f'{i+1} peek 13'
        if sign != b'-' and int(exp) > 2147483647:
            j = next(j for j in range(1,len(exp)+1) if int(exp[:j]) >= 2**31)
            return f'{i+j} peek 14'
        power += (-1 if sign == b'-' else 1)*int(exp)
        i += len(exp)
    if power > 308:
        return f'{i} peek 14'
    v = float(n)
    while power < -308 and v:
        v /= table[308]
        power += 308
    if v:
        v = v * table[power] if power >= 0 else v / table[-power]
    if v == float('inf'):
        return f'{i} peek 14'
    return f'{i} f {fraction["bits"](-v if s.startswith(b"-") else v)}'


a = str(2**64).encode()
cases = [a,a+b'0]',a+b'.5',a+b'.6e-1',a+b'.',a+b'.]',a+b'e+]',a+b'E290',b'-'+a+b'e-999']
for sign in (b'',b'-'):
    for head in (a,b'99999999999999999999',b'184467440737095516159'):
        cases += [sign+head+mid+bytes([c])+b']' for mid in
                  (b'',b'7',b'.',b'.5',b'.6',b'E-',b'.51e+') for c in range(256)]
        cases += [sign+head+b'7'*j+end for j in range(312)
                  for end in (b'',b']',b'.59e-310',b'E-344',b'e214748364899',b'.6e-214748364899')]
expected = list(map(project,cases))
for rows in common['build'](here/'probe.rs',[s.hex() for s in cases]):
    for i,row in enumerate(rows):
        assert row == expected[i],(cases[i],row,expected[i])
        if i < 9:
            print(cases[i],row)
    assert rows[0] != f'20 f {fraction["bits"](float(limit))}'
    assert rows[5] != '22 current 13'
    print('rejected omitted scale and consuming invalid fraction byte')
    print('rows sha256',hashlib.sha256('\n'.join(rows).encode()).hexdigest())
