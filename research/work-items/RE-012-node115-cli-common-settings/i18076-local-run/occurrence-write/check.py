"""Match first and subsequent occurrence stores in the #115 argument matcher."""
import contextlib
import io
from pathlib import Path
import runpy

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as prev:
    growth = runpy.run_path(str(parent/'index-growth/check.py'))
assert prev.getvalue() == (parent/'index-growth/index.log').read_text(encoding="utf-8")
from settings import code, digest, img, span, imm, edge, slot
entry = growth['entry']
print(digest, 'index-growth replay equal')
for a,b in [(0x1667540,0x166777e),(0x1669390,0x1669656)]:
    entry['checked_body'](a,b)
    span(a,b)
span(0x163a21a,0x163a23f)
print(img.writer(slot(code[0x163a239]),0x1667540))
for pc,op,dest in [(0x166755f,'je',0x166766c),(0x166756f,'call',0x1665f10),
                   (0x16675f4,'jne',0x166761b),(0x1667615,'je',0x166772c),
                   (0x166765a,'jne',0x166766c),(0x16676bd,'call',0x1669390),
                   (0x16676d0,'jo',0x166775f),(0x1667734,'je',0x1667771),
                   (0x166773d,'jmp',0x166775f),(0x1669625,'jmp',0x16693dd)]:
    edge(pc,op,dest)
assert 0x16675a2+code[0x166759b].disp == entry['cmp_slot']
print('same bcmp slot',hex(entry['cmp_slot']))
for pc,op in [(0x16675eb,'rax, [rcx + rcx*8]'),(0x16675f6,'r13, [r14 + rax*8]'),
              (0x166760a,'r8'),(0x1667613,'eax, eax'),(0x16693a1,'r15, r8'),
              (0x16695b4,'rax, [r8 + r8*8]'),(0x16695e7,'rcx, qword ptr [r15 + 0x30]'),
              (0x16695eb,'qword ptr [r12 + rax*8 - 8], rcx'),
              (0x166772c,'rax, qword ptr [r13 - 8]'),(0x1667739,'qword ptr [r13 - 8], rax')]:
    assert code[pc].op_str == op
assert imm(0x16676a3)+code[0x16693e2].disp == code[0x166757b].disp == 24
assert [code[k].disp for k in (0x16695bd,0x16695c2)] == [-72,-64]
assert code[0x166766c].disp-code[0x16676af].disp == code[0x16695e7].disp == 48
assert code[0x16695eb].disp == code[0x1667739].disp == -8
assert code[0x1667736].mnemonic == 'inc'
first = imm(0x166766c)
limit = imm(0x1667730) % 2**64
assert first == 1 and limit == 2**64-1
print(img.writer(slot(code[0x1667778]),0x1681da0))
entry['prior']['layout']['body'](0x1681da0,0x1681db9)
span(0x1681da0,0x1681db9)
va = 0x1681dae+code[0x1681da7].disp
msg = img.read(va,imm(0x1681dae))
print(hex(va),msg)
assert b'overflow' in msg
for old,want in [(None,1),(0,1),(1,2),(2,3),(limit-1,limit),(limit,None)]:
    result = first if old is None else None if old == limit else old+1
    print('old',old,'write',result)
    assert result == want
assert code[0x16695eb].disp-8 == code[0x16695e1].disp+8
print('minus 16 would alias value length')
