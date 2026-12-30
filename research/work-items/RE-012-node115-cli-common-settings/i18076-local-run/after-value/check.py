"""Follow #115 storage and the post-insertion pending predicate."""
import contextlib
import io
from pathlib import Path
import runpy

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as prev:
    layout = runpy.run_path(str(parent/'value-layout/check.py'))
assert prev.getvalue() == (parent/'value-layout/layout.log').read_text(encoding="utf-8")
from settings import code, digest, img, span, imm, edge, slot
print(digest, 'value-layout replay equal')
for lo,hi in [(0x1666cc0,0x1666f23),(0x16671a0,0x1667366)]:
    layout['body'](lo,hi)
    span(lo,hi)
for lo,hi in [(0x16362d7,0x1636424),(0x16310ee,0x16310f3),
              (0x16316a0,0x16316aa),(0x1631708,0x1631761),
              (0x1631860,0x1631888)]:
    span(lo,hi)
for pc,dest in [(0x16362fe,0x1666cc0),(0x1636314,0x1667010),
                (0x1636332,0x162fee0),(0x1666cdf,0x16688e0),
                (0x1666e57,0x5c8b150)]:
    print(img.writer(slot(code[pc]),dest))
for pc,op,target in [(0x1666d17,'je',0x1666dde),(0x1666e0c,'je',0x1666e40),
                     (0x1666e3c,'je',0x1666e52),(0x1666e50,'jne',0x1666e5d),
                     (0x16363cb,'call',0x16671a0),(0x16671b5,'je',0x1667348),
                     (0x1667262,'jne',0x1667288),(0x1667286,'je',0x16672dc),
                     (0x16672e1,'jne',0x16672fa),(0x16672ff,'je',0x1667326),
                     (0x166732d,'jne',0x1667348),(0x16363d2,'je',0x16363ec),
                     (0x1631756,'je',0x1631860),(0x1631883,'jmp',0x1631140)]:
    edge(pc,op,target)
assert slot(code[0x1666e2c])==0x64df508
assert code[0x1666e62].op_str=='rcx, [r14 + r14*2]'
assert code[0x1666e74].mnemonic=='inc'
assert code[0x1666e40].op_str=='r15d, 1'
assert code[0x1666e66].operands[0].mem.scale==8
assert [code[k].disp for k in (0x1666e66,0x1666e6a,0x1666e6f)]==[0,8,16]
assert {code[k].disp for k in (0x1666e32,0x1666e46,0x1666e77,0x16672ef)}=={-16}
assert code[0x1666d91].disp==code[0x166726f].disp==-72
assert code[0x1666d96].disp==code[0x166725d].disp==-64
assert code[0x166720a].disp+0x1667211==0x64df9f8
assert code[0x166732f].disp==0x1a0
bit = imm(0x1667337)
pending,done = imm(0x16363d4),imm(0x16363ec)
assert (bit,imm(0x166733a),pending,done)==(2,1,1,6)
assert code[0x16310ee].disp==code[0x1631725].disp==0x70
assert code[0x163172a].disp==0x78
assert imm(0x163633d)==imm(0x16363a1)==imm(0x1631749)==-(1<<63)

def decision(hit, fields, flags):
    if not hit:
        return pending
    if fields[0]==1:
        return 'exact'
    if fields[1]:
        return 'max'
    if fields[2]:
        return pending
    return pending if flags & bit else done

for row,sites in zip(layout['values'],[(0x5657d14,0x5657d20,0x5657d2c),
                                      (0x5659180,0x565918c,0x5659198)]):
    base=code[sites[0]].disp-0x20
    assert [code[s].disp-base for s in sites]==[code[s].disp for s in
                                                (0x16672dc,0x16672fa,0x1667326)]
    fields=[imm(s) for s in sites]
    flags=int(row['initialFlags'],16)
    assert fields==[0,0,0]
    controls=[decision(True,fields,flags),decision(False,fields,flags),
              decision(True,fields,flags^bit)]
    for k in range(3):
        alt=fields.copy()
        alt[k]=1
        controls.append(decision(True,alt,flags))
    assert controls==[6,1,1,'exact','max',1]
    print(row['longName'],'hit miss mask2 exact max min',controls)
    for count,capacity,length in [(0,1,0),(1,1,7),(2,4,0),(3,4,14)]:
        print('projected len',length,'grow',count==capacity,'offset',24*count,
              'next count',count+1,'hit tag',decision(True,fields,flags))
