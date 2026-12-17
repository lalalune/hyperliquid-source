"""Static call and stack-copy checks against all four authenticated workers."""
import capstone
import itertools
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'wrapper-admission'))
from replay import binding, compare, decode, native, sha, trace


def facts(code, a):
    def at(off):
        return code[a+off]

    def imm(off):
        return at(off).operands[-1].imm

    assert at(0x4b7).mnemonic == 'cmp' and at(0x4b7).operands[0].size == 2
    assert at(0x4c1).mnemonic == 'jne' and imm(0x4c1) == a+0x618
    assert binding(at(0x4dc)) == 0x64df480 and imm(0x4d7) == 16
    assert at(0x4e5).mnemonic == 'je' and imm(0x4e5) == a+0x6d0
    assert binding(at(0x6da)) == 0x64df490
    assert binding(at(0x506)) == binding(at(0x696)) == 0x64df4a0
    assert binding(at(0x684)) == 0x2308120
    assert imm(0x51c) == imm(0x516) == 1
    assert imm(0x52b) == a+0xd9 and imm(0x127) == a+0x13d
    # Match XMM load/store pairs by register, retaining the original order.
    source = {}
    copies = {}
    for va, i in sorted(code.items()):
        if a+0x618 <= va < a+0x67f:
            assert i.mnemonic == 'movaps'
            dst, src = i.operands
            if dst.type == capstone.CS_OP_REG:
                source[dst.reg] = src.mem.disp-0x110
            else:
                copies[dst.mem.disp-0x50] = source[src.reg]
    assert sorted(copies) == list(range(0, 112, 16))
    return (binding(at(0x4b2)), imm(0x4b7), at(0x4c7).operands[1].mem.disp-0x110,
            [imm(0x6d0), imm(0x6d5)], [binding(at(i)) for i in (0x156, 0x169)], copies)


def corpus(code, report):
    workers = {a: facts(code, a) for a in native.MAINS}
    for which, byte, size, count, tag, ok, seed in itertools.product(
            range(2), (0, 128), (0, 48, 1<<63, (1<<63)+1, native.U64),
            (0, 100, 101, native.U64), (0, 265, 266, 344, 351, 352, 417, 418, 419, 65535),
            range(2), (0, 149)):
        w = native.WRAPPERS[which]
        a = binding(code[w+(0x7f if byte else 0x140)])
        parser, singleton, start, failure, consumers, copies = workers[a]
        p = report['parameters'][hex(a)]
        record = struct.pack('<H', tag) + bytes((seed+37*i)%256 for i in range(110))
        words = [size, 0x1150+seed, count]
        row = [which, *words, byte, ok, *record]
        route = native.local_route(p, size, count)
        release = f'release {[words[1], size, 0]} ' if size else ''
        if size == int(report['wrapper_special_word'], 16) or route == 'all-collection-route':
            yield row, 'Deferred'
        elif route == 'limit-exit-route':
            header = struct.pack('<QQ', p['raw_exit_tag'], size)
            yield row, release+'exit KnownSelectedReturn '+header.hex()+' Limit'
        else:
            head = f'parse {parser} {words} '
            if tag != singleton:
                copied = b''.join(record[copies[k]:copies[k]+16] for k in sorted(copies))
                route = native.exit_helper_projection(report['exit_helper_parameters'], tag)
                prefix = ('KnownSelectedReturn' if route == 'return-without-internal-call'
                          else 'OtherUnclosedRoute')
                yield row, f'{head}exit {prefix} {copied.hex()} {release}ParserExit'
            elif not ok:
                yield row, f'{head}alloc failed {failure[0]} {failure[1]} AllocationFailure'
            else:
                pair = list(struct.unpack_from('<QQ', record, start))
                calls = ''.join(f'consume {va} {pair} ' for va in consumers)
                yield row, head+'alloc '+release+calls+'ConsumersCalled'


def main():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    report = native.analyze(data)
    print(native.SHA, 'FDEs', len(report['owners']))
    spans = [(a+l, a+h) for a in native.MAINS for l, h in
             [(0xd9, 0x16e), (0x4b2, 0x530), (0x618, 0x69e), (0x6d0, 0x6e2)]]
    spans += [(w+k, w+k+5) for w in native.WRAPPERS for k in (0x7f, 0x140)]
    code = decode(data, spans)
    assert trace(code).replace('ud2 \n', 'ud2\n') == (HERE/'instructions.txt').read_text()
    rows = list(corpus(code, report))
    for a in native.MAINS:
        print(hex(a), facts(code, a))
    for n, off, mask in [(0, 0x4bf, 1), (1, 0x4cb, 8), (2, 0x61c, 16),
                         (3, 0x157, 1), (1, 0x16a, 1), (0, 0x6d1, 1)]:
        site = native.MAINS[n]+off
        changed = bytearray(data)
        changed[native.read(data, site, 1)[0]] ^= mask
        mutant = decode(changed, spans)
        diff = sum(x != y for x, y in zip(rows, corpus(mutant, report), strict=True))
        assert diff
        print('xor', hex(site), mask, 'changed', diff)
    compare(HERE, rows)


if __name__ == '__main__':
    main()
