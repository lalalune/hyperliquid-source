"""Compare compiler objects to complete ELF FDE spans. No code execution."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

assert __debug__
w = Path(sys.argv[1])
b = Path(sys.argv[2]).read_bytes()
slots = {}
for line in (w / 'slots').read_text(encoding="utf-8").splitlines():
    addr, _, kind, value = line.split()
    assert kind == 'R_X86_64_RELATIVE'
    slots[int(addr, 16)] = int(value, 16)
assert slots == {0x64dfdc0: 0x5ce8580, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
direct = {'..Stage$': 0x2aae1b0, '..Trailer$': 0x2ab8fe0, '_Unwind_Resume': 0x63f0a50}
got = {'release_last': 0x64dfdc0, 'panic_in_cleanup': 0x64df4c0, '_rjem_sdallocx': 0x64df4a0}
caller = 0x2b346c6
assert b[caller-4096] == 0xe8
assert caller + 5 + struct.unpack_from('<i', b, caller-4095)[0] == 0x2aaf700


def check(candidate, rows, verbose=False):
    covered = set()
    for offset, kind, value in rows:
        i = int(offset, 16)
        symbol, addend = value.split('-')
        assert int(addend, 16) == 4 and src[i:i+4] == bytes(4)
        if kind == 'R_X86_64_PLT32':
            assert src[i-1] == 0xe8
            table = direct
        else:
            assert kind == 'R_X86_64_GOTPCREL'
            assert src[i-2:i] in (b'\xff\x15', b'\xff\x25')
            table = got
        expected, = [v for k, v in table.items() if k in symbol]
        dest = start + i + 4 + struct.unpack_from('<i', candidate, i)[0]
        assert dest == expected
        if verbose:
            print(offset, kind, value, hex(dest), '=>', hex(slots.get(dest, dest)))
        field = set(range(i, i+4))
        assert covered.isdisjoint(field)
        covered.update(field)
    assert len(candidate) == len(src) == length
    diffs = [i for i in range(length) if candidate[i] != src[i]]
    assert set(diffs) <= covered
    if verbose:
        print('raw equal', length-len(diffs), '/', length, 'diffs', diffs,
              'relocation bytes', len(covered), 'outside differences 0')


for name, fde, va, count in [('Task', 0x4cf420, 0x2aaf700, 10),
                             ('Stage', 0x4cef9c, 0x2aae1b0, 4),
                             ('Trailer', 0x4d1324, 0x2ab8fe0, 4)]:
    p = 0xca6ed8 + fde + 8
    rel, length, aug, lsda = struct.unpack_from('<iIBi', b, p)
    start = p + rel
    assert start == va and aug == 4
    eh = p + 9 + lsda
    src = (w / 'a' / name).read_bytes()
    target = b[start-4096:start-4096+length]
    table_bytes = (w / 'a' / (name+'.eh')).read_bytes()
    assert table_bytes == b[eh:eh+len(table_bytes)]
    print(name, hex(start), hex(start+length), 'LSDA including padding', hex(eh), table_bytes.hex())
    for data in (src, target):
        print(sha256(data).hexdigest(), data.hex())
    rows = [line.split() for line in (w / 'a' / (name+'.rel')).read_text(encoding="utf-8").splitlines()]
    assert len(rows) == count
    check(target, rows, True)
    for at in (0, int(rows[0][0], 16)):
        damaged = bytearray(target)
        damaged[at] ^= 1
        try:
            check(damaged, rows)
        except AssertionError:
            print('rejected bit flip at', at)
        else:
            raise AssertionError('accepted corruption')
