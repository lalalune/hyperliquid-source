"""Read the #115 clearinghouseState route and projected position fields as data."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError('run with assertions enabled')
raw = Path('artifacts/node/115/hl-node').read_bytes()
sha = hashlib.sha256(raw).hexdigest()
assert sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('Linux x86-64 node #115', sha)
secs = sections(raw)
section = {s['name']: s for s in secs}
ends = {r['start']: r['end'] for r in eh_frame_records(raw, secs)[1]}
starts = [0x29738e0, 0x2f00c30, 0x2efa180, 0x2f13fb0, 0x2f15e40,
          0x2ec8ab0, 0x2ee20a0, 0x2ec9e60, 0x2f06b30, 0x2ec4170,
          0x2ec2ac0, 0x2f061b0, 0x2f071e0, 0x2ec0710, 0x2f070e0,
          0x2ec9860, 0x2f182e0, 0x2edf980, 0x2c7fd80]
for a in starts:
    print('FDE', hex(a), hex(ends[a]))
s = section['.rela.dyn']
slots = {a: v for a, tag, v in struct.iter_unpack(
    '<QQq', raw[s['offset']:s['offset']+s['size']]) if tag == 8}


def replay(flip=None):
    def read(a, n, name='.text'):
        s = section[name]
        i = a - s['address']
        assert 0 <= i <= s['size']-n
        if name == '.text':
            assert any(base <= a and a+n <= ends[base] for base in starts)
        pos = s['offset'] + i
        b = bytearray(raw[pos:pos+n])
        if flip is not None and a <= flip < a+n:
            b[flip-a] ^= 1
        if flip is None:
            print(hex(a), b.hex())
        return b

    def rip(a, prefix):
        op = bytes.fromhex(prefix)
        b = read(a, len(op)+4)
        assert b.startswith(op)
        return a + len(b) + struct.unpack_from('<i', b, len(op))[0]

    def string(slot, value):
        n = int.from_bytes(read(slot+8, 8, '.data.rel.ro'), 'little')
        assert n == len(value) and read(slots[slot], n, '.rodata') == value
        if flip is None:
            print('RELA', hex(slot), hex(slots[slot]), value)

    string(0x643a9e0 + 7*16, b'clearinghouseState')
    tag = read(0x29757ab, 6)
    assert tag[:2] == bytes.fromhex('41bd')
    index = int.from_bytes(tag[2:], 'little') - 2
    assert read(0x2f00c42, 4).hex() == '4883e802' and index == 8
    table = rip(0x2f00c52, '488d05')
    assert table == 0x642598
    assert table + int.from_bytes(read(table+4*index, 4, '.rodata'), 'little', signed=True) == 0x2f0129e

    for pc, target in [
        (0x2f012ed, 0x2efa180), (0x2efa1d1, 0x2f13fb0), (0x2f1409c, 0x2f15e40),
        (0x2ec8b8c, 0x2ee20a0), (0x2ec8bd6, 0x2ee20a0), (0x2ee2114, 0x2ec9e60),
        (0x2f06bd8, 0x2ec2ac0), (0x2f06c05, 0x2ec4170), (0x2f06cbd, 0x2ec4170),
        (0x2ec4225, 0x2edf980), (0x2f06269, 0x2ebfd30),
        (0x2f06cfd, 0x2f071e0), (0x2f06d13, 0x2f070e0),
    ]:
        assert rip(pc, 'e8') == target
    for pc, target in [(0x2f15e54, 0x2ec8ab0), (0x2ec9f1a, 0x2f06b30),
                       (0x2ec2b7a, 0x2f061b0), (0x2f071f4, 0x2ec0710),
                       (0x2f070f4, 0x2ec9860), (0x2ec991a, 0x2f182e0)]:
        assert rip(pc, 'e9') == target
    assert slots[rip(0x2edf995, 'ff15')] == 0x44a61d0
    string(rip(0x2ee20de, '488d0d') + 16, b'oneWay')
    for pc, name in [
        (0x2f14075, 'withdrawable'), (0x2f15e48, 'assetPositions'), (0x2f140b1, 'time'),
        (0x2ee20d7, 'type'), (0x2ee2100, 'position'),
        (0x2f06b6b, 'coin'), (0x2f06b99, 'szi'), (0x2f06bc7, 'leverage'),
        (0x2f061fc, 'isolated'), (0x2f06229, 'value'), (0x2f0625a, 'rawUsd'),
        (0x2f062db, 'cross'), (0x2f06300, 'value'),
        (0x2f06bf1, 'entryPx'), (0x2f06c22, 'positionValue'),
        (0x2f06c50, 'unrealizedPnl'), (0x2f06c7e, 'returnOnEquity'),
        (0x2f06cac, 'liquidationPx'), (0x2f06cd6, 'marginUsed'),
        (0x2f071e8, 'maxLeverage'), (0x2f070e8, 'cumFunding'),
        (0x2f18317, 'allTime'), (0x2f18344, 'sinceOpen'), (0x2f1836a, 'sinceChange'),
    ]:
        key = rip(pc, '488d0d' if name in ('cross', 'isolated') else '488d35')
        assert read(key, len(name), '.rodata') == name.encode()
        if flip is None:
            print(name)

    for pc, code in [
        (0x2c7fd94, '488b411048894424404885c0741b'), (0x2c7fdbd, '48c70302000000'),
        (0x2ec8b3b, '4d8b6710'), (0x2ec8b7d, '4d85e40f848c000000'),
        (0x2ec8ba2, '4981c690000000'), (0x2ec8bdb, '4981c690000000'),
        (0x2f061bf, '803f000f84e2000000'), (0x2ec4216, '803b0074164883c308'),
        (0x2ec424c, 'c704306e756c6c'), (0x2f06cf1, '488db388000000'),
        (0x2ec07b9, '0fb603'), (0x2f06d07, '4883c370'),
    ]:
        assert read(pc, len(code)//2).hex() == code


replay()
for va in [0x29757ad, 0x2f1409d, 0x2c7fd9f, 0x2ec8ba5, 0x642367,
           0x2f061c3, 0x2ec424f, 0x2f06cbe, 0x2ec07bb, 0x644574]:
    try:
        replay(va)
    except AssertionError:
        print('rejected bit flip', hex(va))
    else:
        raise AssertionError(hex(va))
