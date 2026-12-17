"""RE-009 normal worker exits, static ELF and independent Rust only."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'singleton-output'))
import runpy, types
output = types.SimpleNamespace(**runpy.run_path(str(HERE.parent/"singleton-output"/"verify.py")))
from replay import LIB, binding, compare, decode, native, sha, trace


def spans():
    return [(a+l, a+h) for a in native.MAINS for l, h in
            [(0x551, 0x5da), (0x694, 0x6d0)]]


def cases(code, previous):
    for i, (row, prefix) in enumerate(previous):
        w = native.WRAPPERS[row[0]]
        a = binding(code[w+(0x7f if row[2] else 0x140)])
        ins = lambda k: code[a+k]
        imm = lambda k: ins(k).operands[-1].imm
        for off, op, dest in [(0x560, 'jne', 0x5b0), (0x56a, 'je', 0x69e),
                              (0x5ab, 'jmp', 0x6a2), (0x5c2, 'je', 0x6be),
                              (0x5d5, 'jmp', 0x694), (0x69c, 'jmp', 0x6be)]:
            assert ins(off).mnemonic == op and imm(off) == a+dest
        assert ins(0x6cf).mnemonic == 'ret' and binding(ins(0x696)) == 0x64df4a0
        assert ins(0x5d1).mnemonic == 'lea'
        high = 1 << 63
        tag = [0, high, high-1, high, high+1, 5][i % 6]
        base = 0 if i % 5 == 1 else 0x5300+i
        state = [tag, base, i+73, native.U64-i]
        after = [[0, 8], [3, 944], [native.U64, 123]][(i//6) % 3]
        out = prefix.removesuffix('done')
        if tag == imm(0x551) & native.U64:
            stack = dict(zip(range(16, 48, 8), state))
            load = lambda k: stack[ins(k).operands[1].mem.disp]
            if load(0x562):
                regs = {'rax': load(0x575), 'rcx': load(0x562), 'rdx': load(0x570)}
                for off in (0x57a, 0x583, 0x588, 0x58d, 0x596, 0x59e):
                    dst, src = ins(off).operands
                    stack[dst.mem.disp] = regs[ins(off).reg_name(src.reg)] if src.type == 1 else src.imm
                slots = ['Some('+str([stack[k+j] for j in (0, 8, 16)])+')' for k in (88, 120)]
                tail = regs['rax']
            else:
                slots, tail = ['None']*2, 0
            out += f"ends {binding(ins(0x6b9))} [{', '.join(slots)}] {tail} "
        else:
            out += f'ring {binding(ins(0x5b5))} {state[:2]} '
            if after[0]:
                size = (after[0] << imm(0x5cd)) * (1+ins(0x5d1).operands[1].mem.scale)
                out += f'free {[after[1], size & native.U64, 0]} '
        yield row+state+after, out+'done'


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'owners', len(native.analyze(data)['owners']), 'source', sha(LIB.read_bytes()))
    earlier = decode(data, output.spans())
    previous = list(output.cases(earlier))
    code = decode(data, spans())
    assert trace(code).replace("ret \n", "ret\n") == (HERE/'instructions.txt').read_text()
    rows = list(cases(earlier | code, previous))
    for n, off in enumerate([0x553, 0x5b6, 0x5d0, 0x6ba]):
        va = native.MAINS[n]+off
        buf = bytearray(data)
        buf[native.read(data, va, 1)[0]] ^= 1
        changed = sum(x != y for x, y in zip(rows, cases(earlier | decode(buf, spans()), previous), strict=True))
        assert changed
        print('xor', hex(va), 1, 'changed', changed)
    compare(HERE, rows)


if __name__ == '__main__':
    main()
