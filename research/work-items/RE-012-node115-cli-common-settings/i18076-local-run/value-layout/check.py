"""Trace selected constructor bytes to scanner-visible records, offline."""
import contextlib
import io
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as prev:
    runpy.run_path(str(parent/'attached-value/trace.py'))
assert prev.getvalue() == (parent/'attached-value/trace.log').read_text(encoding="utf-8")
from settings import code, digest, img, md, span, imm, edge, slot
from lookup import records, groups, rels, show, cs
print(digest, 'attached-value replay equal')

def body(lo, hi):
    img.fde(lo, hi)
    print('FDE', hex(lo), hex(hi))
    for i in md.disasm(img.read(lo, hi-lo), lo):
        code[i.address] = i
    assert i.address+i.size == hi

body(0x166b550,0x166b745)
body(0x1636270,0x1636458)
for a,b in [(0x5657d0b,0x5657fcb),(0x5659174,0x56594a2),
            (0x1638a27,0x1638a6a),(0x1638b4a,0x1638b66),
            (0x1638d2d,0x1638d35),(0x1638ec9,0x1638f5c),
            (0x166b550,0x166b66d),(0x166b6c5,0x166b6da),
            (0x1631ba1,0x1631bf7),(0x162fc61,0x162fcda),
            (0x162fd24,0x162fd2e),(0x162fd56,0x162fd6e),
            (0x163627e,0x1636304)]:
    span(a,b)
show(0x5656c19)
memcpy = 0x64df508
rows = [r for r in rels.splitlines() if r.startswith(f'{memcpy:016x} ')]
assert len(rows)==1 and 'memcpy@GLIBC_2.14' in rows[0]
print(rows[0])
for pc in (0x5656c19,0x1638ece,0x166b592):
    assert pc+code[pc].size+code[pc].disp == memcpy
for pc in (0x5657e39,0x56592a8,0x5657f70,0x1638f56):
    assert slot(code[pc]) == memcpy
print(img.writer(slot(code[0x1638ef1]),0x166b550))
print(img.writer(slot(code[0x16362fe]),0x1666cc0))
edge(0x1638b60,'jne',0x1638d2d)
edge(0x1638d2f,'jne',0x1638ec9)
edge(0x166b56c,'je',0x166b57a)
edge(0x162fcae,'jne',0x162fcda)
edge(0x16362b2,'je',0x16362d7)
assert imm(0x1638d2d)==32
assert imm(0x1638f3b)==imm(0x1638f51)==imm(0x1631bad)==0x1e8
assert code[0x1638f42].disp==code[0x1631ba6].disp==0x148
assert slot(code[0x16362c6])==0x64df9f8

# Track immediate stack stores only. Unknown bytes stay absent.
def initial(start, end):
    buf = {}
    for pc in sorted(k for k in code if start <= k < end):
        i = code[pc]
        dst,src = i.operands
        assert i.mnemonic=='mov' and i.reg_name(dst.mem.base)=='rsp'
        if src.type==cs.x86.X86_OP_IMM:
            for j,v in enumerate(src.imm.to_bytes(dst.size,'little')):
                buf[i.disp+j]=v
    return buf

def copy(buf, src, dst, n):
    return {dst+k-src:v for k,v in buf.items() if src<=k<src+n}

def field(buf, pos, width):
    return int.from_bytes(bytes(buf[pos+k] for k in range(width)),'little')

def pack(stack, base, call, second, final, width):
    temp = copy(stack,base,0x500,imm(call))
    record = copy(temp,0x500,0x5f8,imm(second))
    # The style copy skips +d0..df. Both selected high fields use its second leg.
    parts = [final] if base==0x60 else [0x56593f1,final]
    arg = {}
    for pc in parts:
        off = 0xe0 if pc==0x565940c else 0
        arg.update(copy(record,0x5f8+off,off,imm(pc)))
    return copy(copy(arg,0,0,imm(0x1638ed5)),0,0,width)

values = [r for r in records['options'] if r['longName'] in groups['value']]
assert len(values)==2
for row,(lo,hi,first,second,last) in zip(values,[
        (0x5657d0b,0x5657d8f,0x5657dfa,0x5657e34,0x5657f68),
        (0x5659174,0x56591fb,0x5659269,0x56592a3,0x565940c)]):
    stack = initial(lo,hi)
    base = code[lo].disp
    assert int(row['initialFlags'],16)&imm(0x1638d2d)
    width = imm(0x166b65f)
    buf = pack(stack,base,first,second,last,width)
    assert field(buf,0,8)==0  # conditional +20 rewrite disabled
    term = code[0x16362a8].disp
    delim = code[0x162fca0].disp
    sentinel = imm(0x162fca8)
    assert (field(buf,term,8),field(buf,delim,4))==(0,sentinel)
    assert width==0xf8 and term==0xe0 and delim==0xf0 and sentinel==0x110000
    print(row['longName'], 'base',hex(base),'known bytes',len(buf),
          'terminator ptr',field(buf,term,8),'delimiter',hex(field(buf,delim,4)))
    short = pack(stack,base,first,second,last,delim+3)
    assert delim+3 not in short
    damaged = dict(stack)
    damaged[base+term]=1
    damaged.update({base+delim+k:v for k,v in enumerate(b',\0\0\0')})
    alt = pack(damaged,base,first,second,last,width)
    assert field(alt,term,8)==1 and field(alt,delim,4)==44
    print('controls: truncated copy loses high byte, comma takes split arm, non-null reaches length check if forwarded')

for pc,disp in [(0x5657df5,0x60),(0x5659261,0x2b0),(0x5657ded,0x500),
                (0x5659259,0x500),(0x5657e24,0x5f8),(0x5659293,0x5f8),
                (0x5657f60,0x5f8),(0x56593e9,0x5f8),(0x56593fc,0x6d8),
                (0x5659404,0x390),(0x56593e1,0x2b0),(0x5657f5b,0x60)]:
    assert code[pc].mnemonic=='lea' and code[pc].disp==disp
