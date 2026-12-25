"""Resolve the apply -> selector -> history edges by ELF virtual address."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           'shallow-tree-split' / 'trace_split.py'))
print('RE-009 #3923 #115', t['digest'], 'capstone', t['capstone'].__version__)
for start in (0x5a04e40, 0x5a06600, 0x5a07ec0, 0x5a08720, 0x5a03fa0, 0x5a046f0):
    end = t['bounds'][start]
    pos = start - t['base'] + t['offset']
    body = t['image'][pos:pos + end - start]
    print('FDE', hex(start), hex(end), t['hashlib'].sha256(body).hexdigest())
    code = {i.address: i for i in t['md'].disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    def show(i):
        print(f'{i.address:x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
    if start < 0x5a04e40:
        for i in code.values():
            if i.address <= start + 0x25:
                show(i)
        assert code[start+0x18].op_str == {0x5a03fa0:'0x4dd45c0',0x5a046f0:'0x4dce8b0'}[start]
    elif start < 0x5a07ec0:
        dest = {0x5a04e40:'0x5a07ec0',0x5a06600:'0x5a08720'}[start]
        site, = [a for a,i in code.items() if i.mnemonic == 'call' and i.op_str == dest]
        for a,i in code.items():
            if site-12 <= a <= site:
                show(i)
    else:
        delta = start - 0x5a07ec0
        for a,i in code.items():
            if a-delta <= 0x5a080be or 0x5a0823f <= a-delta <= 0x5a08267:
                show(i)
        for a, slot, buf, dest in [(0x5a07fd3,0x400,0x130,0x5a03fa0),
                                  (0x5a08255,0x3e0,0x180,0x5a046f0)]:
            for op, args in [('lea',f'rdi, [r14 + {slot:#x}]'),
                             ('lea',f'rdx, [rsp + {buf:#x}]'),
                             ('mov','rsi, r15'), ('call',hex(dest))]:
                i = code[a+delta]
                assert (i.mnemonic,i.op_str) == (op,args)
                a += i.size

# Full publisher comparison and the paired backwards cursors they call.
from collections import Counter

def compare(a, b, cursor=False):
    def load(start):
        pos = start - t['base'] + t['offset']
        body = t['image'][pos:pos+t['bounds'][start]-start]
        ins = list(t['md'].disasm(body, start))
        assert sum(i.size for i in ins) == len(body)
        print('pair member', hex(start), hex(t['bounds'][start]), len(ins),
              t['hashlib'].sha256(body).hexdigest())
        return body, ins
    left, first = load(a)
    right, second = load(b)
    counts = Counter()
    masked = 0
    for i,j in zip(first,second,strict=True):
        assert i.address-a == j.address-b and i.size == j.size
        if cursor:
            show(i)
            show(j)
        if i.bytes == j.bytes:
            assert i.mnemonic != 'call'
            continue
        if not cursor:
            show(i)
            show(j)
        assert i.bytes[:-4] == j.bytes[:-4]
        if cursor:
            assert i.mnemonic == j.mnemonic == 'jne' and i.address == a+3
        else:
            assert i.mnemonic == j.mnemonic == 'call'
        def resolve(ins):
            if ins.bytes[:2] == b'\xff\x15':
                return ins.address + ins.size + int.from_bytes(ins.bytes[-4:], 'little', signed=True)
            return int(ins.op_str,16)
        counts[resolve(i), resolve(j)] += 1
        masked += 4
    print('raw_equal', sum(x==y for x,y in zip(left,right,strict=True)),
          'length',len(left),'equal_outside_disp32',len(left)-masked)
    for (x,y),n in counts.items():
        print(hex(x),hex(y),n)
    return counts

assert compare(0x4e2a530,0x4e2a4e0,True) == {(0x514dc20,0x514dc20):1}
calls = compare(0x5a03fa0,0x5a046f0)
assert set(calls) == {(0x4dd45c0,0x4dce8b0),(0x4de5ad0,0x4de4a60),
                      (0x4e2a530,0x4e2a4e0),(0x514dc20,0x514dc20),
                      (0x5248d30,0x5248d30),(0x64df4a0,0x64df4a0),(0x63f0a50,0x63f0a50)}
