"""Static register and branch reconstruction, no target execution."""
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'wrapper-admission'))
from replay import LIB, binding, compare, decode, native, sha, trace

prev = SimpleNamespace(**runpy.run_path(str(HERE.parent/'accumulator-return'/'verify.py')))
rings = [0x25006c0, 0x24ff0b0]
spans = [(a, a+0xe8) for a in rings]
mask = native.U64


def walk(code, a, state, blocks):
    at = lambda k: code[a+k]
    imm = lambda k: at(k).operands[-1].imm
    disp = lambda k: at(k).operands[1].mem.disp
    for k, op, dest in [(0x12,'je',0x3f), (0x33,'ja',0x46), (0x3d,'jmp',0x46),
                        (0x5f,'jmp',0x84), (0x88,'je',0x9f), (0x91,'je',0x70),
                        (0x9d,'jmp',0x70), (0xa2,'jmp',0xc0), (0xc4,'je',0xd9),
                        (0xcc,'je',0xb0), (0xd7,'jmp',0xb0)]:
        assert at(k).mnemonic == op and imm(k) == a+dest
    assert at(0x20).mnemonic == 'cmovae' and binding(at(0x58)) == 0x64df4a0
    assert at(0x9a).op_str == at(0xd4).op_str == 'r12'
    assert at(0xe7).mnemonic == 'ret'
    rcx, r13, rax, base = [state[disp(k)//8] for k in (0xb, 0x14, 0x17, 0x46)]
    if rcx:
        rax -= r13 if rax >= r13 else 0
        rdx = (r13-rax) & mask
        rbx = (rcx-rdx) & mask
        if rcx <= rdx:
            r13, rbx = rcx+rax, 0
    else:
        rax = r13 = rbx = 0
    r15 = (rax << imm(0x4d)) * (1+at(0x51).operands[1].mem.scale)
    out = ''
    for address, count, cmp, field, step, ptr, call in [
            (base+r15, r13-rax, 0x84, imm(0x74), imm(0x78), disp(0x93), 0x7f),
            (base, rbx, 0xc0, disp(0xb0), imm(0xb4), disp(0xce), 0xbb)]:
        counter = (count+1) & mask
        while counter != imm(cmp):
            address &= mask
            size, handle = blocks[((address-base) & mask)//96]
            out += f'read {address} '
            if size:
                out += f'ptr {(address+ptr)&mask} free {[handle, size, 0]} '
            out += f'field {binding(at(call))} {(address+field)&mask} '
            address += step
            counter -= 1
    return out


def cases(code, previous):
    shapes = [(0, 0, 0)] + [(c, h, n) for c in range(1, 8)
                            for h in range(2*c) for n in range(c+1)]
    for i, (row, prefix) in enumerate(previous):
        w = native.WRAPPERS[row[0]]
        worker = binding(code[w+(0x7f if row[2] else 0x140)])
        a = binding(code[worker+0x5b5])
        cap, head, length = shapes[i % len(shapes)]
        base = mask-47 if i % 11 == 0 else 0x40000
        state = [cap, base, head, length]
        blocks = [([0, 1, mask, 256][(i+j)%4], 0x9000+8*j) for j in range(cap)]
        out = prefix.removesuffix('done')+f'ring {a} {state[:2]} '
        out += walk(code, a, state, blocks)
        if cap:
            size = (cap << code[worker+0x5cd].operands[1].imm)
            size *= 1+code[worker+0x5d1].operands[1].mem.scale
            out += f'free {[base, size, 0]} '
        yield row+state+[v for b in blocks for v in b], out+'done'


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'owners', len(native.analyze(data)['owners']), 'source', sha(LIB.read_bytes()))
    frames = {(f['start'], f['end']) for f in native.fde_extents(data)[1]}
    for a in rings:
        assert (a, a+341) in frames
        print(hex(a), 'full FDE', sha(native.read(data, a, 341)[1]))
    earlier = decode(data, prev.spans()+prev.output.spans())
    previous = list(prev.output.cases(earlier))
    code = decode(data, spans)
    assert trace(code).replace('ret \n','ret\n') == (HERE/'instructions.txt').read_text()
    rows = list(cases(earlier | code, previous))
    for i, k in enumerate([0x50, 0x77, 0x80, 0xb3, 0xbc, 0x97]):
        va = rings[i%2]+k
        buf = bytearray(data)
        buf[native.read(data, va, 1)[0]] ^= 1
        changed = sum(x != y for x,y in zip(rows, cases(earlier | decode(buf, spans), previous), strict=True))
        assert changed
        print('xor', hex(va), 1, 'changed', changed)
    compare(HERE, rows)


if __name__ == '__main__':
    main()
