"""Follow the occupied index write, including its first growth."""
import contextlib
import io
from pathlib import Path
import runpy

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as prev:
    entry = runpy.run_path(str(parent/'entry-probe/check.py'))
assert prev.getvalue() == (parent/'entry-probe/entry.log').read_text(encoding="utf-8")
from settings import code, digest, img, span, imm, edge, slot
print(digest, 'entry-probe replay equal')
for lo, hi in [(0x1667010,0x1667194),(0x16603d0,0x1660434),(0x1660590,0x1660679)]:
    entry['checked_body'](lo,hi)
    span(lo,hi)
span(0x16362dc,0x163631a)
span(0x1666d91,0x1666dc0)
for pc, dest in [(0x16362fe,0x1666cc0),(0x1636314,0x1667010),
                 (0x1667028,0x16688e0),(0x1667033,0x6355830),
                 (0x1667134,0x635de30),(0x1667106,0x16603d0),
                 (0x166060b,0x635a7a0),(0x166042e,0x141e264),
                 (0x166718e,0x141e264)]:
    print(hex(pc),img.writer(slot(code[pc]),dest))
for pc, op, dest in [(0x166703c,'je',0x1667184),(0x1667049,'je',0x1667125),
                     (0x1667142,'je',0x1667102),(0x1667144,'jmp',0x166710c),
                     (0x1660405,'call',0x1660590),(0x166040e,'je',0x1660424),
                     (0x16605c8,'je',0x16605d7),(0x16605da,'je',0x1660613),
                     (0x16605eb,'jne',0x1660605),(0x166064a,'jne',0x166065a)]:
    edge(pc,op,dest)
assert [code[k].op_str for k in (0x16362ef,0x16362f2,0x16362f5)] == [
    code[k].op_str for k in (0x163630b,0x163630e,0x1636311)]
assert code[0x1636304].disp == 0x240
assert code[0x1667125].disp == code[0x1668a1c].disp == 8
assert code[0x1667110].op_str == 'qword ptr [rax + r15*8], rbx'
assert code[0x16603eb].mnemonic == 'cmovae'
assert code[0x16603dd].op_str == 'rax, [rsi + rsi]'
assert code[0x1660415].disp == 8 and code[0x1660419].disp == 0
assert code[0x166713e].disp == code[0x1667102].disp == code[0x1666d9b].disp == -56
assert code[0x166710c].disp == code[0x1666da4].disp == -48
assert code[0x166713a].disp == code[0x1667117].disp == code[0x1666da9].disp == -40
assert code[0x1666db2].disp == -32
size,align = imm(0x16603fc),imm(0x16603f6)
minimum,threshold = imm(0x16603e5),imm(0x16603e1)
limit = -imm(0x16605ad)-align
assert (size,align,minimum,threshold,limit) == (8,8,4,5,2**63-8)
assert imm(0x16605dc) == 17

def grow(old):
    cap = old*2 if old*2 >= threshold else minimum
    return None if size*cap > limit else cap

cap,n = imm(0x1666d9b),imm(0x1666da9)
for expected in (1,4,4,4,8):
    full = n == cap
    if full:
        cap = grow(cap)
    assert cap == expected
    print('index',n,'grow',full,'capacity',cap,'bytes',cap*size,'store offset',n*size)
    n += 1
for old in (2,3,limit//size//2,limit//size//2+1):
    print('grow boundary',old,grow(old))
assert grow(2) == 4 and grow(3) == 6
assert grow(2**59-1) == 2**60-2 and grow(2**59) is None
# Occupied path stores through bucket and grow_one's derived base.
writes = {code[0x1667102].disp+code[pc].disp for pc in (0x1660415,0x1660419)}
writes.add(code[0x1667117].disp)
assert writes == {-56,-48,-40}
assert not writes.intersection({-32,-24,-16})
print('occupied metadata writes', sorted(writes), 'value metadata untouched')
