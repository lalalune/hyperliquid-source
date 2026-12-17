"""RE-012 #3927. Static pending root long-option path. No target execution."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

data = Path('artifacts/node/115/hl-node').read_bytes()
sha = hashlib.sha256(data).hexdigest()
if not __debug__:
    raise RuntimeError('run with assertions enabled')
assert sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 node #115', sha)
secs = sections(data)
named = {s['name']: s for s in secs}
frames = {r['start']: r['end'] for r in eh_frame_records(data, secs)[1]}
starts = [0x564d700, 0x163a4b0, 0x1637ae0, 0x1630c90, 0x163a070,
          0x162c890, 0x166abb0, 0x1635940, 0x1673b90, 0x164df60]
for start in starts:
    print('FDE', hex(start), hex(frames[start]))


def read(a, n, section='.text'):
    s = named[section]
    i = a - s['address']
    assert 0 <= i <= s['size'] - n
    if section == '.text':
        assert any(base <= a and a+n <= frames[base] for base in starts)
    off = s['offset'] + i
    return data[off:off+n]


rela = named['.rela.dyn']
slots = {a: t for a, kind, t in struct.iter_unpack(
    '<QQq', read(rela['address'], rela['size'], '.rela.dyn')) if kind == 8}


def edge(a, op, dest, via=None):
    prefix = bytes.fromhex(op)
    raw = read(a, len(prefix) + 4)
    addr = a + len(raw) + struct.unpack_from('<i', raw, len(prefix))[0]
    assert raw.startswith(prefix) and addr == dest
    if via is not None:
        assert slots[dest] == via
    print(hex(a), raw.hex(), '->', hex(addr) + ('' if via is None else ' -> ' + hex(via)))


def project(flip=None):
    def check(a, expected):
        x = bytes.fromhex(expected)
        y = bytearray(read(a, len(x)))
        if flip is not None and a <= flip < a + len(y):
            y[flip-a] ^= 1
        assert y == x, hex(a)
        if flip is None:
            print(hex(a), y.hex())

    check(0x564d9d3, 'c784241002000025040000')  # chain settings
    check(0x163a366, 'f7c300200000')             # separate value
    check(0x163a37a, '49c7460801000000')
    check(0x162c956, 'c744240c00000000')
    check(0x162ce1d, '6641813e2d2d740e')
    check(0x162ce33, '4883f802400f94c589e88b4c240c08c8a8017408')
    check(0x162ce4f, '31ed4080f50189e8')
    check(0x163128d, '4084ed')
    check(0x16317e3, '6681392d2d')
    check(0x1631b16, '41803c363d')  # suffix split
    check(0x1631b37, '4989f7')
    check(0x1631bde, '4c3bbdc8010000')
    check(0x1631d7f, '4d3bbc24d0000000')
    check(0x163a560, '48c787e801000000070201')
    check(0x564de4b, '808c24f009000080')
    check(0x1673de5, '41c6473001')  # unknown argument tag
    check(0x1632062, '48b800000000000000804839c3')
    check(0x1634bf6, 'c3')


project()
edge(0x564d9a0, '488d2d', 0x92a7be)
edge(0x1637cda, '488d05', 0x45a0a8)
edge(0x1637f59, '488d05', 0x46cb4d)
for a, key in [(0x92a7be, b'chain'), (0x45a0a8, b'help'), (0x46cb4d, b'version')]:
    assert read(a, len(key), '.rodata') == key
    print(hex(a), key)
edge(0x1631c90, 'ff15', 0x64e1c58, 0x163a070)
edge(0x16311e3, 'ff15', 0x64e1b90, 0x162c890)
edge(0x1631290, '0f84', 0x16316a0)
edge(0x16317ed, '0f84', 0x1631888)
edge(0x1631bcc, '0f84', 0x1631d21)
edge(0x1631d6c, '0f84', 0x1631ed0)
edge(0x166abb7, '488d15', 0x46d124)
settings = read(0x163a567, 4)
word = int.from_bytes(settings, 'little') | read(0x564de52, 1)[0]
for call, case, shift in [(0x1631eda, 0x166ac29, 18), (0x1631ef2, 0x166acc0, 35)]:
    edge(call, 'ff15', 0x64e1b98, 0x166abb0)
    idx = int.from_bytes(read(call-4, 4), 'little')
    disp = read(0x46d124 + 4*idx, 4, '.rodata')
    assert 0x46d124 + int.from_bytes(disp, 'little', signed=True) == case
    code = read(case, 6 + (shift > 31))
    assert code[-6:] == bytes([193, 232, shift, 36, 1, 195])
    assert not word & (1 << shift)
    print('settings', hex(word), 'index', idx, disp.hex(), hex(case), code.hex(), 'clear bit', shift)
edge(0x1631f8d, 'ff15', 0x64e1c80, 0x1635940)
edge(0x1635a05, 'e8', 0x1673b90)
edge(0x1673d77, '488d35', 0x447d27)
msg = read(0x447d27, 76, '.rodata')
assert msg[2:19] == b" Found argument '" and msg[21:].startswith(b"' which wasn't expected")
print(hex(0x447d27), msg)
edge(0x1632074, '0f84', 0x163291b)
edge(0x163207a, 'e9', 0x16344a0)
edge(0x16344de, 'e9', 0x1634bc6)
edge(0x1633e56, 'e8', 0x1630c90)
edge(0x16343d1, 'ff15', 0x64e1cb8, 0x164df60)
for pc in [0x162ce21, 0x162ce53, 0x163128e, 0x1631b1a, 0x1673de9, 0x163206c]:
    try:
        project(pc)
    except AssertionError as e:
        print('rejected bit flip', hex(pc), 'at', e)
    else:
        raise AssertionError(hex(pc))
