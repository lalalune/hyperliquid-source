"""Static extraction and normal-return differential for four snapshot workers."""
import itertools
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'wrapper-admission'))
from replay import LIB, binding, compare, decode, native, sha, trace


def spans():
    return ([(a+l, a+h) for a in native.MAINS for l, h in
             [(0x112, 0x13d), (0x363, 0x474), (0x50c, 0x551)]]
            + [(w+l, w+h) for w in native.WRAPPERS for l, h in
               [(0xe, 0x23), (0x58, 0x84), (0x8d, 0xa2), (0x119, 0x145)]])


def cases(code):
    high = 1 << 63
    for which, flag, variant in itertools.product(range(2), (0, 1, 255), (0, 128)):
        w = native.WRAPPERS[which]
        a = binding(code[w+(0x7f if variant else 0x140)])

        def at(off):
            return code[a+off]

        def imm(off):
            return at(off).operands[-1].imm

        assert at(0x11c).op_str == 'rax' and at(0x11c).mnemonic == 'inc'
        sentinel = (imm(0x112)+1) & native.U64
        assert at(0x370).operands[0].size == 8
        for off, op, target in [(0x375, 'je', 0x381), (0x384, 'jne', 0x130),
                                (0x3b4, 'je', 0x3d0), (0x3c8, 'jmp', 0x3b0),
                                (0x3e4, 'je', 0x130), (0x3fe, 'jmp', 0x130),
                                (0x137, 'je', 0x403), (0x40b, 'je', 0x41e),
                                (0x446, 'jne', 0x530), (0x46f, 'jmp', 0x544),
                                (0x547, 'je', 0x551)]:
            assert at(off).mnemonic == op and imm(off) == a+target
        assert binding(at(0x3f8)) == binding(at(0x418)) == 0x64df4a0
        assert at(0x54f).op_str == 'qword ptr [rcx]'
        assert at(0x3ac).mnemonic == 'inc' and at(0x3bd).mnemonic == 'dec'
        assert [at(k).operands[1].mem.disp for k in (0x393, 0x39b, 0x3d0)] == [200, 208, 192]
        assert [code[w+k].op_str for k in (0xe, 0x11, 0x14)] == [
            'r14, rcx', 'rbx, rdx', 'r8d, r8d']
        for (cap, base, length), word, handle, mode in itertools.product(
                [(0, 8, 0), (5, 0x4400, 0), (1, 0x4800, 1), (5, 0x5300, 4),
                 (high, native.U64-12, 2)],
                [0, high, high+1, high+2, native.U64],
                [0, 0x6400], [0, 1, 2, 1 << 32, native.U64]):
            context = base ^ word
            row = [which, flag, variant, cap, base, length, word, handle, mode,
                   context, 113, 227]
            out = ''
            if word != sentinel:
                out += f'result {binding(at(0x37c))} '
            if flag == 0:
                counter = (length+1) & native.U64
                field = base + at(0x3a8).operands[1].mem.disp
                while counter != imm(0x3b0):
                    out += f'field {binding(at(0x3c0))} {field & native.U64} '
                    counter -= 1
                    field += at(0x3b6).operands[1].mem.disp
                if cap:
                    out += f'free {[base, cap*imm(0x3ea) & native.U64, 0]} '
            assert imm(0x130) == 16 and imm(0x516) == imm(0x51c) == 1
            out += f'pair {imm(0x51c) << imm(0x40d)} 0 '
            use_context = int(bool(mode & 0xffffffff)) == imm(0x43b)
            target, descriptor = (0x46a, 0x45e) if use_context else (0x53f, 0x530)
            args = {0x2e0: row[10], 0x2e8: row[11]}
            passed = [args[at(k).operands[1].mem.disp] for k in (0x426, 0x41e)]
            ctx = f'Some({context})' if use_context else 'None'
            out += f'output {binding(at(target))} {binding(at(descriptor))} {passed} {ctx} '
            if handle:
                out += f'slot {handle} '
            yield row, out+'done'


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'owners', len(native.analyze(data)['owners']))
    code = decode(data, spans())
    assert trace(code).replace('nop \n', 'nop\n') == (HERE/'instructions.txt').read_text()
    rows = list(cases(code))
    for n, off in [(0, 0x114), (1, 0x3ab), (2, 0x3b9), (3, 0x3ed),
                   (0, 0x410), (1, 0x461), (2, 0x540)]:
        va = native.MAINS[n]+off
        buf = bytearray(data)
        buf[native.read(data, va, 1)[0]] ^= 1
        changed = sum(x != y for x, y in zip(rows, cases(decode(buf, spans())), strict=True))
        assert changed
        print('xor', hex(va), 1, 'changed', changed)
    print('source', sha(LIB.read_bytes()))
    compare(HERE, rows)


if __name__ == '__main__':
    main()
