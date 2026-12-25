"""Follow both HIP-3 number diagnostic callers through the shared conversion."""
import hashlib
from pathlib import Path
import struct
import sys

here = Path(__file__).parent
sys.path.insert(0, str(here.parent/'json-unit-value'))
from replay import body, compare, img

def slot(i):
    return i.address + i.size + i.disp

rel = img.relative_addends([0x64e1350, 0x64e0900])
print(rel)
a = rel[0x64e1350][1]
assert a == 0x5c50d80 and rel[0x64e0900][1] == 0x5c54bd0
c = body(a)
assert c[a+7].op_str == 'rax, rax' and c[a+10].op_str == hex(a+44)
assert c[a+12].op_str == 'eax, 1' and c[a+15].op_str == hex(a+73)
tags = []
for load, store, tag, call in [(44,49,55,62), (17,21,26,33), (73,77,82,89)]:
    assert c[a+load].op_str.endswith('qword ptr [rdi + 8]')
    assert c[a+store].op_str.startswith('qword ptr [rsp + 8],')
    assert c[a+tag].op_str.startswith('byte ptr [rsp],')
    tags.append(c[a+tag].operands[1].imm)
    assert slot(c[a+call]) == 0x64e0900
assert tags == [3,1,2]
body(0x5c54bd0)

def bits(f):
    return struct.unpack('<Q', struct.pack('<d', f))[0]

# Input tuples describe the parser result before the conversion.
samples = []
for n in [0,1,2,127,255,256,2**31,2**53-1,2**53,2**63-1,2**63,2**63+1,2**64-1]:
    samples.append((str(n),1,n))
    samples.append(('-'+str(n),2,(-n)%2**64) if 0<n<=2**63 else
                   ('-'+str(n),0,bits(-float(n))))
    for sign in ('','-'):
        for suffix in ('.0','e0','E+0'):
            f = float(n*10)/10 if suffix == '.0' and n*10 < 2**64 else float(n)
            samples.append((sign+str(n)+suffix,0,bits(-f if sign else f)))
samples.extend([('1.5',0,bits(1.5)),('-1e-1',0,bits(-0.1)),('1e-999',0,0),
                ('-1e-999',0,1<<63),('1e309',3,14),('-1e309',3,14),
                ('1e+',3,5),('-1E?',3,13),('1.',3,13),('-01',3,13)])

def row(item, change=''):
    prior, prefix, s, tag, value = item
    end = len(prefix)+len(s)-(s=='-01')
    line = 1+prefix.count(b'\n')
    column = end-1-prefix.rfind(b'\n')
    if tag == 3:
        if s == '1.':
            line, column = line+1,0
        if s == '-01':
            column += 1
        return f'{int(change=="bypass")} 0 {value} {line} {column} {end}'
    if prior and change != 'repair':
        line, column = 17,81
    out = tag if change == 'tag' else tags[tag]
    if change == 'sign':
        value &= (1<<63)-1
    return f'1 {out} {value} {line} {column} {end}'

cases = [(prior, prefix.encode(), *sample) for prior in (0,1)
         for prefix in ('{"Na":','é\n{"Na":  ','\r\n{"Na":\n\t') for sample in samples]
inputs = [(str(prior).encode()+prefix+s.encode()+(b'' if s=='1e+' else b'\n}')).hex()
          for prior,prefix,s,_,_ in cases]
expected = list(map(row,cases))
for change in ('tag','sign','repair','bypass'):
    diff = sum(row(x,change)!=y for x,y in zip(cases,expected))
    assert diff
    print(change,diff)
for lines in (inputs,expected):
    print(hashlib.sha256(('\n'.join(lines)+'\n').encode()).hexdigest())

for start, reader, repair, current in [(0x1d76fd0,0x1d76380,0x2cf8390,0x1d77b20),
                                       (0x3ef2ab0,0x3ef2440,0x4671240,0x3ef3450)]:
    d = body(start)
    for delta,target in [(0x25d,reader),(0x262,3),(0x267,start+0x28f),(0x26e,start+0x2f6),
                         (0x2c5,reader),(0x2ca,3),(0x2cf,start+0x300),(0x2d6,start+0x2f6),
                         (0x305,start+0x294),(0x2f1,repair)]:
        assert d[start+delta].operands[-1].imm == target, hex(start+delta)
    assert slot(d[start+0x29a]) == 0x64e1350
    r = body(repair)
    assert r[repair+7].op_str == 'qword ptr [rdi + 0x18], 0'
    assert r[repair+12].op_str == hex(repair+47)
    assert r[repair+20].op_str == hex(current)
    assert body(current)[current+0x16].op_str == '0x5c56920'
    compare(inputs,expected,here/'probe.rs','dex-number-callback')
