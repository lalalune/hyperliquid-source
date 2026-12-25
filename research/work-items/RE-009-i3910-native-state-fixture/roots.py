#!/usr/bin/env python3
"""Predict root constants independently from a #115 common leaf export. No Rust root is input."""
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

if not __debug__:
    raise RuntimeError("Run without Python optimization")

tree, projection = map(Path, sys.argv[1:3])
work = tree / 'research/work-items'
wire = (work / 'RE-009-node115-abci-named-checkpoint/populated.rmp').read_bytes()
assert sha256(wire).hexdigest() == 'b058c185d84bd9c0a877c9471dbaa21659024cf18dc474440383ea70c0ac4c03'
assert sha256(projection.read_bytes()).hexdigest() == 'd679e473da128eb689b9864086af968831649f0fbc127d4cbed43e4bcc1c0b78'
ref = runpy.run_path(str(work / 'RE-009-node115-hash-signature-tracker-root/reference.py'))
digest = ref['blake3']
assert ref['self_test']() == 6


def xof_92(row):
    """Single account expansion. Use the reference compressor's rounds with 16-word XOF output."""
    assert len(row) == 92
    cv = ref['_compress'](ref['IV'], row[:64], 0, 64, ref['CHUNK_START'])
    last = struct.unpack('<16I', row[64:] + bytes(36))
    output = bytearray()
    for counter in range(32):
        m = last
        v = cv + list(ref['IV'][:4]) + [counter, 0, 28, ref['CHUNK_END'] | ref['ROOT']]
        for _ in range(7):
            for j in range(8):
                i, d = j % 4, j // 4
                ref['_g'](v, i, 4 + (i + d) % 4, 8 + (i + 2*d) % 4, 12 + (i + 3*d) % 4,
                          m[2*j], m[2*j+1])
            m = tuple(m[i] for i in ref['PERMUTATION'])
        output.extend(struct.pack('<16I', *(a ^ b for a, b in zip(v, v[8:] + cv))))
    assert len(output) == 2048 and output[:32] == digest(row)
    return output


def leaf(raw):
    return 'leaf', digest(raw)


def word(n):
    return leaf(struct.pack('<Q', n))


def children(*values):
    return 'nested', [(i, v) for i, v in enumerate(values) if v is not None]


def clock(date):
    return leaf(ref['time_leaf'](ref['packed_date'](date.year, date.timetuple().tm_yday),
                                 3600*date.hour + 60*date.minute + date.second,
                                 1000*date.microsecond))


def context(blob):
    # Affirm every byte of this fixture's leading context record independently.
    assert blob[:27] == b'\x81\xa8exchange\xde\x00\x3b\xa5locus\xde\x00\x11\xa3ctx\x8d'
    fields = [
        ('hardfork_height', 11), ('hardfork', b'\x82\xa7version\x0c\xa5round\x0d'),
        ('height', 14), ('tx_index', b'\xc0'), ('round', blob[0x5e]),
        ('time', '2024-01-02T03:04:05.678'), ('prev_time', '2024-02-29T03:04:05.123456'),
        ('next_oid', 16), ('next_lid', 17), ('next_twap_id', 18), ('system_nonce', 19),
        ('use_system_nonce', b'\xc3'), ('mac', 20),
    ]

    def encode(value):
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return bytes([0xa0 + len(value)]) + value.encode()
        assert 0 <= value < 128
        return bytes([value])

    record = b''.join(encode(k) + encode(v) for k, v in fields)
    assert blob[27:27+len(record)] == record
    assert blob.count(b'\xa3chn\xa7Testnet') == 1
    return children(word(11), children(word(12), word(13)), word(14), children(None, word(0)),
                    word(blob[0x5e]), clock(datetime.fromisoformat(fields[5][1])),
                    clock(datetime.fromisoformat(fields[6][1])), word(16), word(17), word(18),
                    word(19), leaf(b'\x01'), word(20))


def lt_hash(row=None):
    data = bytes(2048) if row is None else xof_92(row)
    return children(word(int(row is not None)), word(0 if row is None else len(row)),
                    children(leaf(data), word(2048)))


def preimage(blob, row):
    inputs = {
        '0.0': context(blob),
        '0.5': leaf(b'\x02'),
        '31.0.0': children(children(lt_hash(row), lt_hash(), lt_hash()), word(1)),
    }
    nodes = {'': ('nested', [])}
    for record in projection.read_text().splitlines():
        path, value = record.split()
        parent, _, index = path.rpartition('.')
        if value == '?':
            node = inputs.pop(path)
        elif value == '+':
            node = ('nested', [])
        else:
            assert len(value) == 64
            node = ('leaf', bytes.fromhex(value))
        assert path not in nodes
        nodes[path] = node
        nodes[parent][1].append((int(index), node))
    assert not inputs
    assert [i for i, _ in nodes[''][1]] == list(range(59))
    assert [i for i, _ in nodes['0'][1]] == list(range(16))
    return ref['encode'](nodes[''])


account = bytes([9])*20 + bytes(32+8) + bytes.fromhex(
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
print('BLAKE3 controls passed=6 empty_checksum=' + digest(bytes(2048)).hex())
print('account_bytes=92 single_checksum=' + digest(xof_92(account)).hex())
assert wire[0x5e] == 15
changed = wire[:0x5e] + b'\x10' + wire[0x5f:]
roots = []
for name, blob, row in [('ROOT', wire, account), ('CHANGED_ROOT', changed, account),
                        ('EMPTY_ROOT', wire, None), ('EMPTY_CHANGED_ROOT', changed, None)]:
    data = preimage(blob, row)
    root = digest(data)
    roots.append(root)
    if len(sys.argv) == 4:
        assert (Path(sys.argv[3]) / f'{name}.mp').read_bytes() == data, name
    print(f'{name} preimage_bytes={len(data)} sha256={sha256(data).hexdigest()} root={root.hex()}')
assert len(set(roots)) == 4
if len(sys.argv) == 4:
    print('Matched 4 complete Rust preimages byte for byte')
