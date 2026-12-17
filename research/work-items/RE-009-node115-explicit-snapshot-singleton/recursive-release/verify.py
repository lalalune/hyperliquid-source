"""Expand both kinds of field event against the frozen recursive FDE."""
import json
import re
import runpy
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
P = HERE.parent/'payload-arrays'
Q = HERE.parent/'recursive-drop'
payload = SimpleNamespace(**runpy.run_path(str(P/'verify.py')))
from replay import LIB, binding, compare, decode, native, sha, trace

A = 0x230af10
SPAN = [(A,A+297)]


def expand(code, sample):
    off = lambda k: code[A+k].operands[1].mem.disp
    scale = code[A+0x73].operands[2].imm
    for index, (row, text) in enumerate(sample):
        mem = {}
        events = []
        def read(addr, value):
            assert addr not in mem
            mem[addr] = value
            events.append(f'word {addr} ')

        def visit(root, seed, depth):
            def block(size, ptr, n):
                length = [0,1,8,native.U64][(seed+n)%4]
                read(root+off(size), length)
                if length:
                    token = 0x40000000 + 16*len(mem)
                    read(root+off(ptr), token)
                    events.append(f'free {[token,length,0]} ')
            block(0xe,0x16,0)
            block(0x22,0x2b,1)
            base = 0x80000000+4096*len(mem)
            count = seed%3 if depth < 3 else 0
            read(root+off(0x37),base)
            read(root+off(0x3b),count)
            cursor = base
            counter = count+1
            while counter != code[A+0x50].operands[1].imm:
                counter -= 1
                visit(cursor, seed+counter, depth+1)
                cursor += off(0x56)
            capacity = [count, count+1, native.U64][(seed//3)%3]
            read(root+off(0x6a),capacity)
            if capacity:
                events.append(f'free {[base,capacity*scale & native.U64,0]} ')
            block(0x85,0x8e,2)

        def replace(match):
            assert int(match[1]) == A
            events.clear()
            visit(int(match[2]),index+len(mem),0)
            return ''.join(events)

        expected = re.sub(r'field (\d+) (\d+) ', replace, text)
        yield row+[x for pair in mem.items() for x in pair], expected


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'source', sha(LIB.read_bytes()))
    record = json.loads((Q/'results.json').read_text())
    assert sha(native.read(data,A,297)[1]) == record['target_body_sha256']
    assert (A,A+297) in {(f['start'],f['end']) for f in native.fde_extents(data)[1]}
    code = decode(data,SPAN)
    assert binding(code[A+0x60]) == A
    for k in [0x1c,0x31,0x7f,0xa2]:
        assert binding(code[A+k]) == 0x64df4a0
    earlier = decode(data,payload.spans)
    assert trace(earlier).replace('ret \n','ret\n') == (P/'instructions.txt').read_text()
    sample = [(row,text) for i,(row,text) in enumerate(payload.cases(earlier,payload.inputs(data)))
              if i%5 == 1 and row[13] == 0x40000 and row[4] < 0x10000]
    both = sum('field ' in s.split('ring ')[0] and 'field ' in s.split('ring ')[1] for _,s in sample)
    assert both
    print('both call paths in same worker',both)
    rows = list(expand(code,sample))
    for k in [0x19,0x25,0x2e,0x59,0x76,0x88,0x91]:
        buf = bytearray(data)
        buf[native.read(data,A+k,1)[0]] ^= 1
        changed = sum(x[1]!=y[1] for x,y in zip(rows,expand(decode(buf,SPAN),sample),strict=True))
        assert changed
        print('xor',hex(A+k),1,'changed',changed)
    compare(HERE,rows)


if __name__ == '__main__':
    main()
