"""RE-001 #3906. Check the differing call sites from #11355 against six direct builds."""
import hashlib
import io
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Snapshot of twin_start and the operand offsets selected by differing_fields
# in RE-001-node115-exact-copy-registration/differing.json at c6f0aa41fc.
# Other distinct addresses can have recursively equivalent referents.
CASES = {
    'buffer-pair': (0x4db5530, 0x3cb3360, [255]),
    'key20-rows': (0x4db3300, 0x3cb2d50, [230, 458]),
    'optional-buffer': (0x4db2f80, 0x3cb67f0, [217]),
    'vault-rows': (0x4dac840, 0x3cb53f0, [177, 236, 446, 467, 512]),
    'paired-maps': (0x4db9ea0, 0x3cbaa40, [145, 204, 414, 435, 480]),
    'address-nonce': (0x4dbbc90, 0x3cbbb20, [153, 236, 415, 436]),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def operand(data, start, offset):
    return start + offset + 4 + int.from_bytes(data[offset:offset+4], 'little', signed=True)


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(image) == SHA):
        raise AssertionError()
    print('Linux x86-64 node #115', SHA)
    elf = ELFFile(io.BytesIO(image))

    def read(start, length):
        base, = elf.address_offsets(start, length)
        return image[base:base+length]

    calls = {}
    for name, (start, twin, offsets) in CASES.items():
        packet = Path(__file__).resolve().parent.parent / ('RE-001-node115-l1map-' + name)
        doc = json.loads((packet / 'census.json').read_bytes())
        if not (doc['target_sha256'] == SHA):
            raise AssertionError()
        row, = doc['records']
        if not (row['start'] == start and row['status'] == 'relocation-qualified'):
            raise AssertionError()
        n = row['end'] - start
        body = (packet / 'bodies.bin').read_bytes()
        if not (len(body) == n and digest(body) == row['source_body_sha256']):
            raise AssertionError()
        node, other = read(start, n), read(twin, n)
        if not (digest(node) == row['target_body_sha256']):
            raise AssertionError()
        if not (sum(x == y for x, y in zip(body, node)) == row['raw_equal']):
            raise AssertionError()
        mask = set()
        checked = []
        for field, dest, symbol in zip(row['relocations'], row['destinations'], row['symbols'], strict=True):
            off = field['offset']
            if not (field['width'] == 4 and field['addend'] == -4):
                raise AssertionError()
            if not (body[off:off+4] == bytes(4) and operand(node, start, off) == dest):
                raise AssertionError()
            mask.update(range(off, off+4))
            if off not in offsets:
                continue
            if not (field['kind'] == 4 and node[off-1] == other[off-1] == 0xe8):
                raise AssertionError()
            old = operand(other, twin, off)
            if not (old != dest):
                raise AssertionError()
            helper, = [h for h in row['helpers'] if h['start'] == dest]
            if not (symbol.removeprefix('.text.') == helper['symbol']):
                raise AssertionError()
            if not (helper['status'] == 'relocation-qualified'):
                raise AssertionError()
            size = helper['end'] - dest
            if not (size == helper['source_length']):
                raise AssertionError()
            if not (digest(read(dest, size)) == helper['target_body_sha256']):
                raise AssertionError()
            if not (calls.setdefault(dest, helper) == helper):
                raise AssertionError()
            checked.append(off)
            print(f'{start:#x}+{off:#x} twin {twin:#x} calls {old:#x}, build maps to {dest:#x}',
                  f"raw {helper['raw_equal']}/{size}, fields {len(helper['relocations'])}")
        if not (checked == offsets and len(mask) == 4 * len(row['relocations'])):
            raise AssertionError()
        if not (all(i in mask or x == y == z for i, (x, y, z) in enumerate(zip(body, node, other)))):
            raise AssertionError()
    if not (len(calls) == 16):
        raise AssertionError()
    print('Distinct callee addresses', len(calls), 'distinct compiled bodies',
          len({h['source_body_sha256'] for h in calls.values()}))


if __name__ == '__main__':
    main()
