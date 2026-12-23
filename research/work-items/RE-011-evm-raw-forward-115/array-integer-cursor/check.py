"""Compare integer exits to #115's threshold, cursor and SSE2 conversion."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent/'string-buffer-words/check.py'))
common['inspect_target']([
    (0x1700040,0x17001c7,'0f0a6e5198b3c70119cc805ab2e1e6bd9123cd124c71703ac58d3d7abc7b8827'),
    (0x17009c0,0x1700a07,'0494e261f29d136410a8a26dca8fd8c32563e0b117b8d3d5397414492a54037a'),
    (0x16ffc80,0x16ffce6,'ae39e0e66e5d9b9c9f957ad799cf5bd9d9303e72b5943331879578f47135acb2'),
    (0x16ffcf0,0x1700032,'728b6d27a0b2a79856a86ea394e6ffdbd2d471bda30c822a0fc0fa1f4be00cf2')
],0x170582a,{0x64e0b08:0x5c54800,0x64e1340:0x5c51b90,0x64df520:0x1681da0})
image = common['image']


def field(va, fmt):
    return struct.unpack_from('<'+fmt, image, va-4096)[0]


for edge,target in [(0x170009b,0x16ffc80),(0x1700183,0x17009c0),(0x16ffca6,0x5c56920),(0x17009d6,0x5c56920)]:
    assert field(edge,"B") == 232 and edge+5+field(edge+1,"i") == target
for edge in (0x1700158,0x1700167):
    assert field(edge,'B') == 233 and edge+5+field(edge+1,'i') == 0x16ffcf0
threshold = field(0x17000b5,'Q')
last = field(0x170011e,'B')
assert threshold+1 == (2**64-1)//10 and last == 5
assert field(0x1700089,'I') == field(0x17001b4,'I') == 13
assert field(0x1700171,'I') == 5
assert 0x16ffd7f + field(0x16ffd7b,'i') == 0x451210
assert 0x16ffd87 + field(0x16ffd83,'i') == 0x450170
for va in (0x451210,0x450170):
    print(hex(va),image[va:va+16].hex())
high = struct.unpack_from('<II',image,0x451210)
bias = struct.unpack_from('<dd',image,0x450170)
sign = field(0x16ffd9a,'Q')


def negative(n):
    # punpckldq, subpd, unpckhpd, addsd, or
    halves = struct.unpack('<II',struct.pack('<Q',n))
    lanes = [struct.unpack('<d',struct.pack('<II',lo,hi))[0]-base
             for lo,hi,base in zip(halves, high, bias)]
    return struct.unpack('<Q',struct.pack('<d',lanes[1]+lanes[0]))[0] | sign


def project(data):
    i = int(data.startswith(b'-'))
    neg = bool(i)
    if i == len(data):
        return 'current',5,i
    x = data[i]-48
    i += 1
    if x not in range(10):
        return 'current',13,i
    while i < len(data) and 48 <= data[i] <= 57:
        if not x:
            return 'peek',13,i
        digit = data[i]-48
        if x > threshold and (x != threshold+1 or digit > last):
            return 'long',x,i
        x = x*10+digit
        i += 1
    if data[i:i+1] == b'.':
        return 'decimal',x,i
    if data[i:i+1] in (b'E',b'e'):
        return 'exp',x,i
    if neg:
        word = (-x) % 2**64
        return ('i',word,i) if word & sign else ('f',negative(x),i)
    return ('byte' if x < 256 else 'u'),x,i


cases = [b'-',b'-]',b'00',b'-01',b'255]',b'256',b'-0',b'-9223372036854775808',
         b'-9223372036854775809',b'18446744073709551615',b'18446744073709551616']
cases += [prefix+bytes([i]) for prefix in (b'-',b'0',b'-0',b'255',b'-21') for i in range(256)]
cases += [s+str(n).encode()+suffix for s in (b'',b'-')
          for n in list(range(258))+[2**k+d for k in (32,53,63,64) for d in range(-3,4)]
          + [10*(threshold+d)+i for d in range(3) for i in range(10)]
          + [2**63+1024*j+d for j in range(1,20,2) for d in (-1,0,1)]
          for suffix in (b'',b'.',b'E',b'e',b',')]
for rows in common['build'](here/'probe.rs',[v.hex() for v in cases]):
    for i,(data,row) in enumerate(zip(cases,rows)):
        want = ' '.join(map(str,project(data)))
        assert row == want,(data,row,want)
        if i < 11:
            print(data,row)
    assert rows[2] != 'peek 13 2' and rows[6] != 'byte 0 2'
    assert rows[10] != 'long 1844674407370955161 20'
    print('rejected consumed leading-zero suffix, unsigned zero and consumed overflow digit')
