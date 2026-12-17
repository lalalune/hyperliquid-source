"""Offline normal paths from the singleton worker through both ring spans."""
import re
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'wrapper-admission'))
from replay import LIB, binding, compare, decode, native, sha, trace

ring = SimpleNamespace(**runpy.run_path(str(HERE.parent/'ring-traversal/verify.py')))
starts = [0x24a9b70, 0x24aa210]
spans = [(a, a+0x224) for a in starts]
mask = native.U64


def arrays(code, a, address, seed, memory):
    at = lambda k: code[a+k]
    disp = lambda k: at(k).operands[1].mem.disp
    imm = lambda k: at(k).operands[-1].imm
    assert at(0x17).mnemonic == 'neg' and at(0x1a).mnemonic == 'jno'
    assert imm(0x1a) == a+0x68 and at(0x223).mnemonic == 'ret'
    # pointer load, length load, nonzero/zero LEAs, advance, call,
    # capacity address (None for saved r15), multiply and release
    if seed % 2:
        memory[address] = 1 << 63
        path = [(0x25,0x29,0x40,0x62,0x48,0x4f,0x1c,0xb4,0xc1),
                (0xd0,0xd4,0xf0,0x10e,0xf7,0xfe,0xc7,0x189,0x1a3)]
    else:
        path = [(0x68,0x6c,0x80,0xa2,0x88,0x8f,None,0x119,0x126),
                (0x135,0x139,0x150,0x16e,0x157,0x15e,0x1a9,0x1b5,0x1c2),
                (0x1c8,0x1cc,0x1e0,0x201,0x1e5,0x1ef,0x208,0x189,0x1a3)]
    out = f'word {address} '
    for j, (ptr, length, nz, zero, step, call, cap, mul, release) in enumerate(path):
        assert binding(at(release)) == 0x64df4a0
        assert at(step).mnemonic == 'add' and at(mul).mnemonic == 'imul'
        n = (seed//2+j)%4
        capacity = [n, n+3, mask, (1<<63)+1][(seed//8+j)%4]
        base = 0x100000 + 0x10000*((address&0xffff)//8%17) + j*4096
        p, l = (address+disp(ptr))&mask, (address+disp(length))&mask
        c = (address+disp(cap))&mask if cap else address
        memory[p], memory[l], memory[c] = base, n, capacity
        out += f'word {p} word {l} '
        cursor = base
        for i in range(n):
            tag = [0, mask, 1<<63, 1][(i+j+seed)%4]
            memory[cursor] = tag
            arg = cursor+disp(nz if tag else zero)
            out += f'word {cursor} field {binding(at(call))} {arg} '
            cursor += imm(step)
        if cap:
            out += f'word {c} '
        if capacity:
            out += f'free {[base, (capacity*imm(mul))&mask, 0]} '
    return out


def cases(code, previous):
    for i, (row, prefix) in enumerate(previous):
        memory = {}
        def expand(match):
            a, addr = map(int, match.groups())
            return arrays(code, a, addr, i+addr//96, memory)
        out = re.sub(r'field (\d+) (\d+) ', expand, prefix[prefix.index('ring '):])
        yield row+[x for pair in memory.items() for x in pair], prefix[:prefix.index('ring ')]+out


def inputs(data):
    prev = ring.prev
    code = decode(data, prev.spans()+prev.output.spans()+ring.spans)
    assert trace(decode(data, ring.spans)).replace('ret \n','ret\n') == (ring.HERE/'instructions.txt').read_text()
    return list(ring.cases(code, prev.output.cases(code)))


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'source', sha(LIB.read_bytes()))
    frames = {(f['start'], f['end']) for f in native.fde_extents(data)[1]}
    for a in starts:
        assert (a, a+952) in frames
        print(hex(a), 'full FDE', sha(native.read(data, a, 952)[1]))
    code = decode(data, spans)
    assert trace(code).replace('ret \n','ret\n') == (HERE/'instructions.txt').read_text()
    previous = inputs(data)
    rows = list(cases(code, previous))
    for i, k in enumerate([0x50,0x8b,0xb7,0xff,0x15f,0x18c,0x1f0,0x205]):
        va = starts[i%2]+k
        buf = bytearray(data)
        buf[native.read(data, va, 1)[0]] ^= 1
        changed = sum(x[1]!=y[1] for x,y in zip(rows, cases(decode(buf, spans), previous), strict=True))
        assert changed
        print('xor', hex(va), 1, 'changed', changed)
    compare(HERE, rows)


if __name__ == '__main__':
    main()
