"""Connect settings reads in the pending classifier and the miss path."""
import contextlib
import io
import sys
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(parent))
with contextlib.redirect_stdout(io.StringIO()) as trace:
    from lookup import img, code, md, show, slot, digest, cs
assert trace.getvalue() == (parent / 'lookup.log').read_text()
print(digest, 'lookup replay equal', sys.version.split()[0], cs.__version__)
for lo, hi in [(0x163a4b0,0x163a66c),(0x162c890,0x162ced6),
               (0x1630c90,0x16352c2),(0x166abb0,0x166accd)]:
    img.fde(lo, hi)
    print('FDE',hex(lo),hex(hi))
    for i in md.disasm(img.read(lo, hi-lo),lo):
        code[i.address] = i
    assert i.address+i.size == hi

def span(a,b):
    while a < b:
        show(a)
        a += code[a].size
    assert a == b

def imm(a):
    op = code[a].operands[-1]
    assert op.type == cs.x86.X86_OP_IMM
    return op.imm

def edge(a,op,target):
    assert (code[a].mnemonic,imm(a)) == (op,target)

span(0x166abb0,0x166abc7)
base = 0x166abbe + code[0x166abb7].disp
assert base == 0x46d124
assert code[0x166abbe].op_str == 'rcx, dword ptr [rdx + rcx*4]'
assert code[0x166abc2].op_str == 'rcx, rdx'
assert code[0x166abc5].op_str == 'rcx'
bits = {}
for k,expected in [(2,18),(3,27),(37,34),(38,35)]:
    addr = base+4*k
    raw = img.read(addr,4)
    dest = base + int.from_bytes(raw,'little',signed=True)
    print('selector',k,hex(addr),raw.hex(),hex(dest))
    shift = code[dest]
    assert shift.mnemonic == 'shr' and imm(dest)==expected
    mask = code[dest+shift.size]
    assert (mask.mnemonic,mask.op_str)==('and','al, 1')
    end = mask.address+mask.size
    assert code[end].mnemonic=='ret'
    span(dest,end+1)
    bits[k] = 1 << imm(dest)

for a,b in [(0x163a560,0x163a56b),(0x16310a3,0x16310b0),(0x1631139,0x163113e),
            (0x16311d3,0x16311fb),(0x1631218,0x1631258),(0x1631c55,0x1631c6b),
            (0x1631df5,0x1631e0b),(0x1631ed0,0x1631f00),(0x162c89e,0x162c8e2),
            (0x162c956,0x162c96b),(0x162cd5d,0x162cd68),(0x162cd8f,0x162cdc1)]:
    span(a,b)
for pc,k in [(0x162c8b9,2),(0x162c8d8,3),(0x16311f5,37),(0x163124a,37),
             (0x1631eda,2),(0x1631ef2,38)]:
    assert imm(pc-5)==k and code[pc-5].op_str.startswith('esi, ')
    assert slot(code[pc])==0x64e1b98
    print(hex(pc),k,img.writer(slot(code[pc]),0x166abb0))
print(img.writer(slot(code[0x16311e3]),0x162c890))
edge(0x162c8ca,'jne',0x162c95e)
edge(0x162c8e0,'je',0x162c956)
edge(0x162c965,'je',0x162cd8f)
edge(0x1631252,'jne',0x1631a11)
edge(0x1631ee2,'jne',0x1632c4d)
edge(0x1631efa,'jne',0x1632c55)
assert imm(0x162c956)==0 and imm(0x162c8c2)==1
assert code[0x16310a3].op_str=='rax, [r12 + 0x1e8]'
assert code[0x162c8aa].op_str=='r13, [rdi + 0x1e8]'
default = imm(0x163a560)
seen = imm(0x1631c5a)
assert seen == imm(0x1631dfa) == 1 << 37
assert imm(0x163122b)==bits[37]
assert imm(0x162cd5d)<<32 == bits[38]

def routes(word):
    local = 'one' if word & bits[2] else 'numeric' if word & bits[3] else 'zero'
    scan = 'divert' if word & bits[37] else 'ordinary'
    miss = 'first' if word & bits[2] else 'second' if word & bits[38] else 'diagnostic'
    return local,scan,miss

for state in (default,default|seen):
    for toggle,want in [(0,('zero','ordinary','diagnostic')),
                        (18,('one','ordinary','first')),
                        (27,('numeric','ordinary','diagnostic')),
                        (34,('zero','divert','diagnostic')),
                        (35,('zero','ordinary','second'))]:
        word = state ^ (1<<toggle if toggle else 0)
        print(hex(word),*routes(word))
        assert routes(word)==want
# Simulate substituting the adjacent selector's table cell for selector 2.
bits[2],bits[3] = bits[3],bits[2]
assert routes(default | (1<<18)) == ('numeric','ordinary','diagnostic')
print('swapped cells 2/3 change bit-18 control')
