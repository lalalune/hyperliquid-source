"""Static #115 named save call and return paths. Run from repository root."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
import subprocess
import hashlib

def body(start):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    raw = t['image'][pos:pos+end-start]
    code = list(t['md'].disasm(raw,start))
    assert sum(i.size for i in code) == len(raw)
    print('FDE',hex(start),hex(end),len(code),hashlib.sha256(raw).hexdigest())
    return raw,code

def show(i):
    print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())

def pair(left,right):
    a,x = body(left)
    b,y = body(right)
    assert len(a)==len(b) and len(x)==len(y)
    print('raw equal',sum(m==n for m,n in zip(a,b)),'/',len(a))
    for i,j in zip(x,y):
        if i.bytes!=j.bytes:
            show(i)
            show(j)
    return x,y

workers=pair(0x4e35e90,0x4e363c0)
writers=pair(0x4e4af80,0x4e4b3f0)

def slot(i):
    return i.address+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)

def projection(code, corrupt=False):
    # Byte labels after the two calls. Height was spilled between them.
    mem={'rsp':list(range(128)), 'rbx':[None]*56}
    regs={}
    for i in code:
        if not 0xe2 <= i.address-code[0].address < 0x105:
            continue
        dst,src=i.operands
        if src.type==t['capstone'].CS_OP_MEM:
            start=src.mem.disp
            regs[dst.reg]=mem[i.reg_name(src.mem.base)][start:start+src.size]
        else:
            start=dst.mem.disp
            if corrupt and start==40:
                start=24
            mem[i.reg_name(dst.mem.base)][start:start+dst.size]=regs[src.reg]
    return mem['rbx']

t['md'].detail=True
for n,(publisher,wrapper,worker,writer,codec) in enumerate([
        (0x5485a60,0x4e49960,0x4e35e90,0x4e4af80,0x5480950),
        (0x5485f80,0x4e45a30,0x4e363c0,0x4e4b3f0,0x5481900)]):
    for a,b in [(publisher,wrapper),(wrapper,worker),(worker,writer),(writer,codec)]:
        _,code=body(a)
        hits=[i for i in code if i.mnemonic=='call' and i.op_str==hex(b)]
        assert hits
        for i in hits:
            show(i)
    _,code=body(worker)
    for i in code:
        if i.address-worker<0x55 or 0xcf<=i.address-worker<0x105:
            show(i)
    assert slot(next(i for i in code if i.address==worker+0x39))==0x64e61d0
    expected=list(range(80,104))+list(range(48,80))
    assert projection(code)==expected and projection(code,True)!=expected
    print('output stack labels',expected,'corrupted destination rejected')
    for i in writers[n]:
        if i.address-writer<0xf7 or 0x2e4<=i.address-writer<0x2fc:
            show(i)
    assert slot(next(i for i in writers[n] if i.address==writer+0xe3))==0x64e09e8

relocs=subprocess.check_output(['readelf','-Wr',t['target']],text=True)
for addr,dest in [(0x64e61d0,0x38c2e00),(0x64e09e8,0x15024a0)]:
    row,=[line for line in relocs.splitlines() if line.startswith(f'{addr:016x} ')]
    assert row.split()[2:]==['R_X86_64_RELATIVE',f'{dest:x}']
    print(row)
