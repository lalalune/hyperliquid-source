"""MIT. Static #115 long integer payload differential."""
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'fraction-scale'))
from compare import body, image, ins, ref, slot, imm, scaled, compare

body(0x1d76380)
assert slot(0x1d7646d) == 0x5c51b90
body(0x5c51b90)
assert imm(0x5c51d26) == 0x5c50e60
body(0x5c50e60)
assert slot(0x5c510a4) == 0x5c52460
assert imm(0x5c51c46) == imm(0x5c50f6c) == 0x5c515f0
assert slot(0x5c51cbe) == slot(0x5c50fde) == 0x945558
for x,y,z in [(0x5c51c55,0x5c50f76,0x1d76050),(0x5c51c5d,0x5c50f7e,0x1d76058),
              (0x5c51c85,0x5c50fa6,0x1d7607f),(0x5c51cf8,0x5c5101d,0x1d760f8)]:
    assert ref(x) == ref(y) == ref(z)
assert imm(0x5c51d30) == 14
assert imm(0x5c51bda) == imm(0x5c51bf9)+1 == 10
assert imm(0x5c51c28) == ord('.')
assert {imm(0x5c51c36),imm(0x5c51c3b)} == set(b'eE')
assert imm(0x5c50e98) == imm(0x1d763f2)
assert imm(0x5c50eee) == imm(0x1d7645f)

def project(s,flip):
    digits,tail = re.fullmatch(rb'-?([0-9]+)(.*)',s,re.S).groups()
    # Longest fitting decimal prefix, independent of checked accumulation.
    width = min(len(digits),20)
    if int(digits[:width]) >= 1<<64:
        width -= 1
    assert len(digits) > width
    n = int(digits[:width])
    scale = len(digits)-width-int(flip)
    if tail.startswith(b'.'):
        tail = tail[1:]
        if not tail:
            return str(imm(0x5c5104e))
        frac = re.match(rb'[0-9]*',tail)[0]
        if not frac:
            return str(imm(0x5c51059))
        tail = tail[len(frac):]
        # At most one more digit can fit after the integer overflow.
        if n == imm(0x5c50e98)+1 and int(frac[:1]) <= imm(0x5c50eee):
            n = 10*n + int(frac[:1])
            scale -= 1
    if tail[:1] in (b'e',b'E'):
        rest = tail[1:]
        if rest in (b'',b'+',b'-'):
            return '5'
        exp = re.match(rb'[+-]?[0-9]+',rest)
        if not exp:
            return '13'
        scale = min(2**31-1,scale+int(exp[0]))
    return scaled(n,scale,s.startswith(b'-'))

cases = set()
for prefix in (b'18446744073709551616',b'-184467440737095516199',b'184467440737095516150',
               b'-99999999999999999999999'):
    for sep in (b'',b'.',b'.5',b'.6',b'e',b'.021e-'):
        cases.add(prefix+sep)
        cases.update(prefix+sep+bytes([i]) for i in range(256))
for k in range(1,405):
    for prefix in (b'1844674407370955161',b'-10000000000000000000'):
        base = prefix+b'9'*k
        for suffix in (b'',b'.',b'.e',b'.5',b'.600',b'E+2147483647',b'e-2147483647',
                       b'.01e-'+str(k).encode(),b'e-'+str(k+18).encode()):
            cases.add(base+suffix)
compare(cases,project)
