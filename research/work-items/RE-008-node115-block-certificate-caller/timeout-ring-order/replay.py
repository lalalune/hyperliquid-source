"""Static #115 ring writer dataflow checks. Run from repository root."""
import hashlib
import platform
import sys
from pathlib import Path

import capstone

sys.path.insert(0, 'research/work-items/RE-014-tree-next-115')
from elfview import View

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda data: hashlib.sha256(data).hexdigest()


def inspect_writer(start, digest):
    assert __debug__
    v = View('artifacts/node/115/hl-node')
    assert sha(v.b) == SHA
    print('RE-008 #115', SHA, platform.python_version(), 'Capstone', capstone.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {}
    for va, expected in [
        (0x5967060, '282efc31007652c7cb683db808a7f887da16531512a63737c0e8a48c4880d8e4'),
        (0x4de66a0, 'd5571c24234a030f0cdb0d9015caeb0d8fe41893261c14885839c5d24023401d'),
        (start, digest),
    ]:
        begin, end = v.fde(va)
        data = v.read(begin, end - begin)
        assert va == begin and sha(data) == expected
        print('FDE', hex(va), hex(end), expected)
        for pc, size, op, args in md.disasm_lite(data, va):
            code[pc] = (op, args)
            if va != 0x5967060 or pc == 0x5967232:
                print(hex(pc), v.read(pc, size).hex(), (op + " " + args).rstrip())
        assert pc + size == end
    assert code[0x5967232] == ('call', '0x4de66a0')
    assert code[0x4de66a9] == ('jno', '0x4de66bc')
    assert code[0x4de66bf] == ('call', '0x58263c0')
    assert code[0x4de66b2] == ('call', '0x51ffde0')
    return code


def order(code, cap, head, live):
    # Follow the two ranges from the successful count write at 0x58263ef.
    if live:
        first = head - (cap if head >= cap else 0)
        room = cap - first
        if live > room:
            end, second = cap, live - room
        else:
            end, second = first + live, 0
    else:
        first = end = second = 0
    def immediate(pc):
        return int(code[pc][1].split(', ')[-1], 0)
    cursor = first * immediate(0x582644e)
    stop = end * immediate(0x5826455)
    tail = second * immediate(0x582645c)
    rows = []
    for limit in (stop, tail):
        while cursor != limit:
            assert len(rows) < live and cursor % 104 == 0
            rows.append(cursor // 104)
            cursor += immediate(0x582652e)
        cursor = 0
    assert len(rows) == live
    return rows


if __name__ == '__main__':
    code = inspect_writer(0x58263c0, '61e494a8ea10e2761fdf6b5113d23de24dd9c13b36fe9345d9f3143fb3c04ecf')
    assert code[0x5826421] == ('ja', '0x5826449')
    assert code[0x5826483] == ('mov', 'rbp, r13')
    assert code[0x582653e] == ('jmp', '0x5826480')
    assert code[0x58264c5][1].endswith('[rbp + 0x18]')
    assert code[0x58264e4][1] == 'rax, [rbp + 0x60]'
    cases = []
    for cap in range(14):
        for head in range(max(1, 2 * cap)):
            for live in range(cap + 1):
                cases.append(' '.join(map(str, [cap, head, live, *order(code, cap, head, live)])))
    print('cases', len(cases), 'sha256 LF', sha(('\n'.join(cases)+'\n').encode()))
    print('wrapped', order(code, 5, 4, 4))
    for pc in (0x582644e, 0x5826455, 0x582645c, 0x582652e):
        bad = code | {pc: ('mutated', '0x60')}
        try:
            order(bad, 5, 4, 4)
        except AssertionError:
            print('rejected stride mutation', hex(pc))
        else:
            raise ValueError(hex(pc))
    Path('work/i3926-ring.txt').write_text('\n'.join(cases)+'\n', encoding="utf-8")
