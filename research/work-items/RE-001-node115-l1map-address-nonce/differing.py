"""RE-001 #3906. Check the differing call sites from #11355 against six direct builds."""
import hashlib
import io
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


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
    assert digest(image) == SHA
    print('Linux x86-64 node #115', SHA)
    elf = ELFFile(io.BytesIO(image))

    def read(start, length):
        base, = elf.address_offsets(start, length)
        return image[base:base+length]

    calls = {}
    for name, (start, twin, offsets) in CASES.items():
        packet = Path(__file__).resolve().parent.parent / ('RE-001-node115-l1map-' + name)
        doc = json.loads((packet / 'census.json').read_bytes())
        assert doc['target_sha256'] == SHA
        row, = doc['records']
        assert row['start'] == start and row['status'] == 'relocation-qualified'
        n = row['end'] - start
        body = (packet / 'bodies.bin').read_bytes()
        assert len(body) == n and digest(body) == row['source_body_sha256']
        node, other = read(start, n), read(twin, n)
        assert digest(node) == row['target_body_sha256']
        assert sum(x == y for x, y in zip(body, node)) == row['raw_equal']
        mask = set()
        checked = []
        for field, dest, symbol in zip(row['relocations'], row['destinations'], row['symbols'], strict=True):
            off = field['offset']
            assert field['width'] == 4 and field['addend'] == -4
            assert body[off:off+4] == bytes(4) and operand(node, start, off) == dest
            mask.update(range(off, off+4))
            if off not in offsets:
                continue
            assert field['kind'] == 4 and node[off-1] == other[off-1] == 0xe8
            old = operand(other, twin, off)
            assert old != dest
            helper, = [h for h in row['helpers'] if h['start'] == dest]
            assert symbol.removeprefix('.text.') == helper['symbol']
            assert helper['status'] == 'relocation-qualified'
            size = helper['end'] - dest
            assert size == helper['source_length']
            assert digest(read(dest, size)) == helper['target_body_sha256']
            assert calls.setdefault(dest, helper) == helper
            checked.append(off)
            print(f'{start:#x}+{off:#x} twin {twin:#x} calls {old:#x}, build maps to {dest:#x}',
                  f"raw {helper['raw_equal']}/{size}, fields {len(helper['relocations'])}")
        assert checked == offsets and len(mask) == 4 * len(row['relocations'])
        assert _strict_all(i in mask or x == y == z for i, (x, y, z) in enumerate(zip(body, node, other)))
    assert len(calls) == 16
    print('Distinct callee addresses', len(calls), 'distinct compiled bodies',
          len({h['source_body_sha256'] for h in calls.values()}))


if __name__ == '__main__':
    main()
