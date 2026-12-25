"""Static #115 position paths. Execute only the locally built Rust probe."""
from pathlib import Path
import hashlib
import sys

here = Path(__file__).parent
sys.path.insert(0, str(here.parent / "json-unit-value"))
from replay import body, compare, img

def check(start, edges):
    ins = body(start)
    for delta, target in edges.items():
        assert ins[start+delta].operands[-1].imm == target, hex(start+delta)
    return ins

pos = check(0x5c56920, {0x24: 10, 0x66: 10})
assert pos[0x5c56990].mnemonic == 'inc' and pos[0x5c56995].mnemonic == 'sub'
slots = img.relative_addends([0x64e1340, 0x64e1348])
print(slots)
assert slots[0x64e1340][1] == 0x5c51b90 and slots[0x64e1348][1] == 0x5c525c0
check(0x5c51b90, {0xb6: 0x5c515f0, 0x196: 0x5c50e60, 0x1b7: 0x5c52670})
check(0x5c525c0, {0x73: 14, 0x8a: 0x5c52670})

for mag, dec, exp, peek, current, integer in [
    (0x1d76380, 0x1d75ea0, 0x1d76760, 0x1d75420, 0x1d77b20, '7'),
    (0x3ef2440, 0x3ef20f0, 0x3ef2820, 0x3ef1a90, 0x3ef3450, '7'),
    (None, 0x5c50e60, 0x5c515f0, 0x5c50df0, 0x5c52670, '9'*25),
]:
    if mag:
        call = check(mag, {0x11a: dec})[mag+0xed]
        assert call.address+call.size+call.disp == 0x64e1340
        check(dec, {0x44: exp, 0x191: exp, 0x15a: 5, 0x163: dec+0x297,
                    0x175: dec+0x28e, 0x28e: 13, 0x2a5: peek, 0x307: current})
    else:
        check(dec, {0x10c: exp, 0xdc: dec+0x1f9, 0x1ee: 5, 0x1f9: 13,
                    0x212: peek, 0x263: current})
    e = check(exp, {0x73: exp+0x257, 0x1ec: 5, 0x1fd: current, 0x215: 14,
                    0x226: current, 0x257: 13, 0x25f: exp+0x1f4})
    assert e[exp+0x67].op_str == 'qword ptr [rsi + 0x28], r14'
    tail = e[exp+0x251]
    assert tail.address+tail.size+tail.disp == 0x64e1348
    p = check(peek, {0x26: 0x5c56920})
    assert p[peek+0x11].mnemonic == 'inc' and p[peek+0x1f].mnemonic == 'cmovae'
    check(current, {0x16: 0x5c56920})

    cases = []
    for prefix in ('', 'é\r\n', '\n\né'):
        for sign in ('', '-'):
            stem = (prefix+'{"Na": '+sign+integer).encode()
            for marker in (b'.', b'e', b'E+', b'.2e-'):
                head = stem+marker
                cases.append((head, len(head), 5, False))
                for char in [chr(i) for i in range(128)]+['é','🦀']:
                    if char.isdigit() or (marker == b'e' and char in '+-'):
                        continue
                    look = marker == b'.'
                    cases.append((head+char.encode()+b'\n}', len(head)+int(not look), 13, look))
                cases.append((head+b'1}', len(head)+1, 0, False))
            for power, rest in [(b'309', b'\n'), (b'2147483648', b'77')]:
                head = stem+b'e'+power
                cases.append((head+rest, len(head), 14, False))

    def row(raw, n, code, look, mutation=''):
        if not code:
            return f'ok {n}'
        if mutation == 'consume' and look:
            n, look = n+1, False
        end = n+int(look and mutation != 'skip')
        if mutation == 'extra' and not look and code == 13:
            end += 1
        part = raw[:end]
        return f'{code} {1+part.count(10)} {len(part)-1-part.rfind(bytes([10]))} {n}'

    inputs = [x[0].hex() for x in cases]
    expected = [row(*x) for x in cases]
    for change in ('consume', 'skip', 'extra'):
        diff = sum(row(*x, change) != y for x,y in zip(cases, expected))
        assert diff
        print(change, diff)
    for lines in (inputs, expected):
        print(hashlib.sha256(('\n'.join(lines)+'\n').encode()).hexdigest())
    compare(inputs, expected, here/'probe.rs', 'dex-number-position')
