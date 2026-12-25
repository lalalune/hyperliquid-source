"""Decode the #115 unit diagnostic format arguments without running target code."""
import hashlib
from pathlib import Path
import sys
from struct import unpack

here = Path(__file__).parent
sys.path.insert(0, str(here.parent/'json-unit-value'))
from replay import body, img, compare


def rip(i):
    return i.address + i.size + i.disp


def data(a, n):
    x = img.read(a, n)
    print(hex(a), x.hex(), x)
    return x


def literal(code, a):
    i = code[a]
    return data(rip(i), code[a+i.size].operands[-1].imm).decode()


def template(a, sizes):
    out = []
    for size in sizes:
        assert data(a, 1) == bytes([size])
        out.append(data(a+1, size).decode())
        a += 1+size
        assert data(a, 1) == b'\xc0'
        a += 1
    return out, a


def digest(rows):
    print(hashlib.sha256(('\n'.join(rows)+'\n').encode()).hexdigest())


if __name__ == '__main__':
    rel = img.relative_addends([0x6424418, 0x647f588, 0x64e0900, 0x64ec4f0,
                                0x64dfed0, 0x64e0418, 0x64e14f0, 0x64df6e8])
    print(rel)
    expected = []
    for base, reader in [(0x1e3e7c0, 0x1d76fd0), (0x3fd2750, 0x3ef2ab0)]:
        caller = body(base)
        slot = rip(caller[base+0xf8])+24
        assert caller[base+0x107].op_str == hex(reader)
        method = rel[slot][1]
        expected.append(literal(body(method), method+11))
        r = body(reader)
        for offset, tag in [(0xd5, 0), (0x1b3, 256), (0x280, 11), (0x289, 10)]:
            i = r[reader+offset]
            assert i.operands[-1].imm == tag
            assert r[i.address+i.size].op_str == hex(reader+0x217)
        assert rip(r[reader+0x21a]) == 0x64e0900
    assert expected == ['unit', 'unit']
    c = body(rel[0x64e0900][1])
    assert rip(c[0x5c54bf8]) == 0x64ec4f0
    assert rip(c[0x5c54c0c]) == 0x5c57950
    assert body(0x5c57950)[0x5c57957].op_str.endswith('[rcx + 0x18]')
    (prefix, middle), end = template(rip(c[0x5c54c18]), [14, 11])
    assert data(end, 1) == b'\0'
    constructor = body(c[0x5c54c24].operands[0].imm)
    assert rip(constructor[0x5c54e68]) == 0x64e14f0
    fmt = body(rel[0x64ec4f0][1])
    assert rip(fmt[0x5c551c2]) == 0x64dfed0
    core = body(rel[0x64dfed0][1])
    table = rip(core[0x5c4f387])
    boolean, seq, mapping = [table+unpack('<i', data(table+4*k, 4))[0] for k in (0,10,11)]
    assert rip(core[boolean+18]) == 0x64e0418
    display = body(rel[0x64e0418][1])
    (before,), tail = template(rip(core[boolean+37]), [9])
    assert data(tail, 3) == b'\x01`\0'
    after = chr(img.read(tail+1, 1)[0])
    values = [before+literal(display, a)+after for a in (0x16896b8,0x16896cd)]
    values.extend([literal(core, seq+11), literal(core, mapping+11)])
    cases, answers = [], []
    for key in ('Na', 'UserDisabled', 'ValidatorDisabled', 'm'):
        for space in ('', ' ', '\t  '):
            for suffix in ('', '}', 'x'):
                for i, token in enumerate(('true','false','[','{','-','0','"','?','tr!')):
                    base = '{"'+key+'":'+space
                    cases.append(base+token+suffix)
                    pos = len(base)+[4,5,0,0,1,0,1,0,3][i]
                    message = prefix+values[i]+middle+expected[0] if i<4 else '-'
                    answers.append(f'{pos} {message}')
    for a, b in [('unit','unit variant'), ('true','false'), ('sequence','map'), ('`','')]:
        count = sum(x.replace(a,b)!=x for x in answers)
        assert count
        print('mutation', repr(a), count)
    digest(cases)
    digest(answers)
    compare(cases, answers, here/'probe.rs', 'mdunitmessage')
