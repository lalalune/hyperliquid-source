"""Writer cursor over normalized synthetic TC node images, ELF VAs."""
import sys
from pathlib import Path
from struct import pack, pack_into, unpack_from
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'timeout-ring-order'))
from replay import inspect_writer, sha

code = inspect_writer(0x51ffde0, 'c60b3622adc562be2ea2ebe5008a9db038afa89bfa0923edf93441b154cb06b2')
assert code[0x51fff20][1].endswith('[r12 + 0x370]')
assert code[0x51fff34][1].endswith('[r12 + 0x454]')
assert code[0x51fff40][1].endswith('[r13 + 0x456]')
assert code[0x51fff58][1].endswith('[rcx*8 + 0x460]')
assert code[0x51ffffb][1].endswith('[rbx*4 + 0x378]')
assert code[0x5200025] == ('shl', 'rbx, 4')
assert code[0x520004b][1].endswith('[r13 + 0x48]')


def build(height, widths):
    arena = [None]
    def add(level, parent, edge):
        handle = len(arena)
        length = widths[level]
        data = bytearray((handle * 73 + i * 31 + i // 256) & 255
                         for i in range(0x458 + (8 * (length + 1) if level else 0)))
        arena.append(data)
        pack_into('<Q', data, 0x370, parent)
        pack_into('<HH', data, 0x454, edge, length)
        if level:
            for i in range(length + 1):
                pack_into('<Q', data, 0x458 + i * 8, add(level - 1, handle, i))
        return handle
    add(height, 0, 0)
    return arena


def cursor(nodes, height, total, right=0x460):
    node, index = 1, 0
    for _ in range(height):
        node = unpack_from('<Q', nodes[node], 0x458)[0]
    rows = bytearray()
    for _ in range(total):
        up = 0
        while index >= unpack_from('<H', nodes[node], 0x456)[0]:
            up += 1
            index = unpack_from('<H', nodes[node], 0x454)[0]
            node = unpack_from('<Q', nodes[node], 0x370)[0]
            if not node:
                raise ValueError('parent boundary')
        source, slot = nodes[node], index
        if up:
            node = unpack_from('<Q', source, right + index * 8)[0]
            for _ in range(up - 1):
                node = unpack_from('<Q', nodes[node], 0x458)[0]
            index = 0
        else:
            index += 1
        scaled = slot + 4 * slot
        key, value = 0x378 + scaled * 4, scaled << 4
        rows += source[key:key+20] + source[value:value+73]
    return rows


def compact(n):
    if n <= 250:
        return bytes([n])
    for tag, size in [(251, 2), (252, 4), (253, 8)]:
        if n < 1 << (8*size):
            return bytes([tag]) + n.to_bytes(size, 'little')


def variant(rows):
    # Zero address, no hashes, zero time, composite, zero round and empty QC.
    buf = bytearray(bytes(24) + b'\x01' + bytes(39) + compact(len(rows)//93))
    for off in range(0, len(rows), 93):
        buf += rows[off:off+20]
        for word in unpack_from('<9Q', rows, off+20):
            buf += compact(word)
        buf.append(rows[off+92])
    buf.append(0)
    return buf


output = bytearray()
for widths in [[i] for i in range(12)] + [[5, 1], [11, 11], [5, 5, 2], [2, 1, 3, 1],
                                            [1] + [0]*7 + [1], [2] + [0]*8 + [1]]:
    h = len(widths)-1
    nodes = build(h, widths)
    count = sum(unpack_from('<H', n, 0x456)[0] for n in nodes[1:])
    expected = cursor(nodes, h, count)
    if h:
        assert cursor(nodes, h, count, 0x458) != expected
    try:
        cursor(nodes, h, count + 1)
    except ValueError as error:
        assert str(error) == 'parent boundary'
    else:
        raise AssertionError('extra item')
    output += pack('<QQQ', len(nodes)-1, h, count)
    for n in nodes[1:]:
        output += pack('<Q', len(n)) + n
    output += expected
    wire = variant(expected)
    output += pack("<Q", len(wire)) + wire
    print(widths, count, sha(expected), 'overrun rejected', 'wrong child rejected' if h else 'leaf')
print('snapshot and expected bytes', len(output), sha(output))
Path('work/i3926-tree.bin').write_bytes(output)
