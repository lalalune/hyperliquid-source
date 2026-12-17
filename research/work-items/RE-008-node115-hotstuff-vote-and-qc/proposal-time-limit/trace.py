"""Offline reconstruction of the fixed positive-duration path only."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
import runpy
import sys

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'ancestor-batch-exclusion/trace.py'))
data = r['data']
for slot, target in [(0x64e0f70,0x15ed960),(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0)]:
    print(next(x for x in r['relocs'].splitlines() if x.startswith(f'{slot:016x} ')
               and 'R_X86_64_RELATIVE' in x and x.endswith(f' {target:x}')))
edges = {
    0x2e1494b: ("setl","dl"),
    0x2e14980: ("setb","dl"),
    0x2e1498b: ("jb","0x2e146d0"),
    0x2e14995: ("jne","0x2e146d0"),
    0x2e11a27: ('call','0x2e13ea0'),
    0x2e1484f: ('movsd','xmm0, qword ptr [rip - 0x29bb46f]'),
    0x2e14857: ('call','qword ptr [rip + 0x36cc713]'),
    0x2e148b4: ('call','qword ptr [rip + 0x36cc6be]'),
    0x2e14920: ('call','qword ptr [rip + 0x36cc17a]'),
    0x2e14928: ('je','0x2e14952'),
    0x162a9d4: ('jg','0x162aa0c'),
    0x162aa6b: ('imul','rax, rdx, 0x15180'),
    0x1629100: ('jbe','0x162929c'),
    0x1629265: ('jb','0x162921b'),
    0x1629274: ('shl','edi, 0xd'),
    0x15eda77: ('jae','0x15edae7'),
}
r['record']([(0x2e112f0,0x2e11afb),(0x2e13ea0,0x2e153c9),(0x15ed960,0x15edb81),
             (0x162a9a0,0x162ab02),(0x16290d0,0x16292fc)],
            [(0x2e11a27,0x2e11a2c),(0x2e1436a,0x2e1438b),(0x2e14826,0x2e1499b),(0x15ed960,0x15ed96e),
             (0x15eda39,0x15eda79),(0x15edae7,0x15edb6e),(0x162a9a0,0x162aaa2),
             (0x16290d0,0x16292ae)],edges,[(a,-1) for a in edges])
assert any('.rodata ' in l and '0000000000430400 430400' in l for l in r['headers'].splitlines())
for a,n in [(0x4593e8,8),(0x4679d0,12),(0x46bcaa,401),(0x46be3b,400)]:
    print(hex(a),data[a:a+n].hex())
bits, = unpack_from('<Q', data, 0x4593e8)
assert bits >> 52 == 0x402 and (bits << 3) % (1 << 52) == 0
delta = ((1 << 52) | bits % (1 << 52)) >> 49
assert delta == 10
maximum = unpack_from('<iII',data,0x4679d0)
starts = [365*i + n for i,n in enumerate(data[0x46bcaa:0x46be3b])]
flags = data[0x46be3b:0x46be3b+400]
assert starts[-1] == 146097
def pack(y, day):
    return (y << 13) | (day << 4) | flags[y % 400]

cases, expected = [], []
for y in [-262143, *range(-400,401),262141,262142]:
    cycle, i = divmod(y,400)
    length = starts[i+1] - starts[i]
    for day in (1, length-1, length):
        for s,ns in [(0,0),(86389,999999999),(86390,0),(86399,1),(86399,1000000000),(86399,1999999999)]:
            cases.append(f'{pack(y,day)} {s} {ns}\n')
            absolute = (cycle*starts[-1]+starts[i]+day-1)*86400 + s + delta
            d,sec = divmod(absolute,86400)
            c,z = divmod(d,starts[-1])
            j = bisect_right(starts,z)-1
            year = c*400+j
            expected.append(maximum if year > 262142 else (pack(year,z-starts[j]+1),sec,ns%10**9))
raw = check_output([sys.argv[1]],input=''.join(cases).encode())
actual = [tuple(map(int,l.split())) for l in raw.splitlines()]
assert len(actual)==len(expected)
for case,a,e in zip(cases,actual,expected):
    assert a==e,(case,a,e)
print('matches',len(actual),'stdout sha256',sha256(raw).hexdigest(),'fallback',maximum)
