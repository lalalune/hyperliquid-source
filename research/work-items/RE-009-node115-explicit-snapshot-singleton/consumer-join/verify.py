"""Decode stack transfers as data relations. Helpers return synthetic records."""
import itertools
import struct
import sys
from pathlib import Path
from capstone import CS_OP_REG, CS_OP_IMM

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'wrapper-admission'))
from replay import binding, compare, decode, native, sha, trace, LIB


def spans():
    return ([(a+l, a+h) for a in native.MAINS for l, h in
             [(0, 0x16), (0xd9, 0x368), (0x482, 0x48f), (0x526, 0x530)]]
            + [(w+l, w+h) for w in native.WRAPPERS for l, h in
               [(0x35, 0x84), (0x119, 0x145)]])


def pack(words):
    return struct.pack('<'+'Q'*len(words), *words)


def project(code, row):
    which, flag, third, variant, *values = row
    w = native.WRAPPERS[which]
    a = binding(code[w+(0x7f if variant else 0x140)])
    cb = binding(code[w+(0x5c if variant else 0x11d)])
    assert [code[w+k].operands[1].mem.disp for k in (0x35, 0x39)] == [24, 25]
    assert [code[a+k].op_str for k in (0x11, 0x14, 0x482, 0x526, 0x10b)] == [
        'r13d, ecx', 'ebx, edx', 'dword ptr [rsp + 4], r13d',
        'r13d, dword ptr [rsp + 4]', 'eax, bl']
    stack = bytearray(0x300)
    stack[4:8] = flag.to_bytes(4, 'little')
    # Six pushes, frame, return address, two preceding stack arguments.
    slot = code[a+10].operands[1].imm + 9*8
    stack[slot:slot+8] = pack([cb])
    out = ''
    for k, start, stop in [(0x156, 2, 5), (0x169, 5, 14)]:
        dest = code[a+(0x145 if start == 2 else 0x15b)].operands[1].mem.disp
        stack[dest:dest+8*(stop-start)] = pack(values[start:stop])
        out += f'{binding(code[a+k])} {values[:2]} '

    def words(pos, n):
        return list(struct.unpack_from('<'+'Q'*n, stack, pos))

    regs = {'rsp': 0}
    pc = a+0x16e
    index = 14
    while True:
        i = code[pc]
        pc += i.size
        op = i.mnemonic
        if op == 'call':
            if i.address == a+0x363:
                assert regs['rsi'] == 16
                out += f"{binding(i)} {words(regs['rdx'], 3)} "
                pos = regs['rcx']
                if index == 20:
                    out += f'{words(pos, 1)[0]} {words(pos+8, 6)}'
                    retained = f'Some({words(192, 3)})'
                else:
                    out += str(words(pos, 9))
                    retained = 'None'
                return out + f' Worker{native.MAINS.index(a)} {values[2]} {retained}'
            out += f"{binding(i)} {words(regs['rsi'], 3)} {regs['edx']} {regs['rcx']} "
            dest = regs['rdi']
            stack[dest:dest+24] = pack(values[index:index+3])
            index += 3
            continue
        if op == 'test':
            assert i.op_str == 'r13b, r13b'
            continue
        if op in ('je', 'jne', 'jmp'):
            if op == 'jmp' or ((op == 'je') == (third == 0)):
                pc = i.operands[0].imm
            continue
        assert op in ('lea', 'mov', 'movabs', 'movups', 'movaps')
        dst, src = i.operands

        def addr(x):
            assert not x.mem.index
            return regs[i.reg_name(x.mem.base)] + x.mem.disp

        if op == 'lea':
            v = addr(src)
        elif src.type == CS_OP_REG:
            v = regs[i.reg_name(src.reg)]
        elif src.type == CS_OP_IMM:
            v = src.imm & native.U64
        else:
            v = int.from_bytes(stack[addr(src):addr(src)+src.size], 'little')
        if dst.type == CS_OP_REG:
            regs[i.reg_name(dst.reg)] = v
        else:
            stack[addr(dst):addr(dst)+dst.size] = v.to_bytes(dst.size, 'little')


def rows(code):
    for args in itertools.product(range(2), (0, 1, 128, 255), (0, 1, 2, 128, 255),
                                  (0, 1, 255), (0, 1 << 63, native.U64)):
        row = list(args[:4])+[(args[4]+i*0x8102030405060709) & native.U64 for i in range(23)]
        yield row, project(code, row)


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print(native.SHA, 'owners', len(native.analyze(data)['owners']))
    code = decode(data, spans())
    assert trace(code) == (HERE/'instructions.txt').read_text()
    baseline = list(rows(code))
    for n, off, mask in [(0, 0x1e8, 8), (1, 0x268, 1), (2, 0x364, 1), (3, 0x319, 1)]:
        va = native.MAINS[n]+off
        buf = bytearray(data)
        buf[native.read(data, va, 1)[0]] ^= mask
        diff = sum(x != y for x, y in zip(baseline, rows(decode(buf, spans())), strict=True))
        assert diff
        print('xor', hex(va), mask, 'changed', diff)
    print('source', sha(LIB.read_bytes()))
    compare(HERE, baseline)


if __name__ == '__main__':
    main()
