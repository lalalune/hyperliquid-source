"""MIT. Place the two BOLE lookups from disjoint #115 callers."""
from hashlib import sha256
import json
import struct
import sys

import capstone

from census import HERE, ROOT, SIZE, VA, build_delta
import unwind_compare_115 as uc

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def digest(blob):
    return sha256(blob).hexdigest()


def donors(image):
    assert image.fdes[VA]['end'] == VA+SIZE and image.body(VA, SIZE) == bytes(SIZE)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def calls(start, sites):
        end = image.fdes[start]['end']
        assert end <= VA or start >= VA+SIZE
        code = {ins.address: ins for ins in decoder.disasm(image.body(start, end-start), start)}
        for pc in sites:
            ins = code[pc]
            assert ins.mnemonic == 'call'
            if ins.bytes[0] == 0xe8:
                dst = ins.operands[0].imm
                assert dst in image.fdes
            else:
                assert ins.bytes[:2] == b'\xff\x15'
                dst = pc + ins.size + ins.disp
            print(f'FDE {start:#x} call {pc:#x} -> {dst:#x}')
            yield dst

    # Both disjoint routines call this tree and ring pair.
    tree, ring = calls(0x296a390, [0x296c266, 0x296c297])
    assert list(calls(0x2a40cc0, [0x2a414f0, 0x2a41569, 0x2a415b6, 0x2a415e5])) == [
        tree, tree, ring, ring]
    # The user-position and reserve callbacks share the deque specialization.
    assert list(calls(0x38e5d00, [0x38e6031])) == [ring]
    a, slot, other, b = calls(0x38e64b0, [0x38e66c4, 0x38e67f4, 0x38e6823, 0x38e6918])
    assert a == b == ring and slot == other
    section = image.secs['.rela.dyn']
    data = image.data[section['offset']:section['offset']+section['size']]
    divider, = [v for x, k, v in struct.iter_unpack('<QQq', data) if x == slot and k == 8]
    assert divider in image.fdes
    return tree, ring, slot, divider


def placement(write=False):
    if not __debug__:
        raise ValueError('run with assertions')
    node = ROOT / uc.TARGET
    data = bytearray(node.read_bytes())
    assert digest(data) == SHA
    print('Linux x86-64 node #115', SHA)
    sec = next(s for s in uc.sections(data) if s['name'] == '.text')
    at = VA - sec['address'] + sec['offset']
    data[at:at+SIZE] = bytes(SIZE)
    image = uc.Image(data)
    tree, ring, slot, divider = donors(image)
    raw = (HERE/'bodies.bin').read_bytes()
    assert len(raw) == SIZE and digest(raw) == '709dbbf57eb0096e1c978db8483d573c753c90660cbecf7574982e4f3085bf77'
    fields = [(0x6b, tree), (0x8f, ring), (0xe7, slot),
              (0x12b, tree), (0x14f, ring), (0x1a9, slot)]
    placed = bytearray(raw)
    for off, dest in fields:
        assert not any(placed[off:off+4])
        struct.pack_into('<i', placed, off, dest-VA-off-4)
    print('predicted', len(placed), digest(placed))

    # No target body, census placement metadata or callee identities needed above.
    with node.open('rb') as stream:
        stream.seek(at)
        target = stream.read(SIZE)
    assert placed == target
    evidence = (HERE/'census.json').read_bytes()
    doc = json.loads(evidence)
    assert doc['target_sha256'] == SHA
    for addr, check in zip((tree, ring, divider), [*doc['support'], doc['division']], strict=True):
        expected = bytes.fromhex(check['source_hex'])
        assert image.fdes[addr]['end'] == addr+len(expected)
        assert image.body(addr, len(expected)) == expected
    record, = doc['records']
    roles = {tree: 'search_tree', ring: 'binary_search_by', slot: '__udivti3'}
    for (off, dest), row in zip(fields, record['relocations'], strict=True):
        assert (row['offset'], row['kind'], row['width'], row['addend']) == (
            off, 9 if dest == slot else 4, 4, -4)
        assert roles[dest] in row['symbol']
        wrong = bytearray(placed)
        alternate = slot+8 if dest == slot else tree if dest == ring else ring
        struct.pack_into('<i', wrong, off, alternate-VA-off-4)
        assert wrong != target
    print('all three complete helpers agree, 4 search swaps and 2 shifted slots rejected')
    delta = build_delta(doc['records'], digest(raw), digest(evidence))
    old, = delta['windows']
    assert old['target_body_sha256'] == digest(placed)
    path = str(HERE.relative_to(ROOT)/'placed.bin')
    row = dict(old, prior_candidate=old, relocations=None,
               source=dict(old['source'], path=path, body_sha256=digest(placed)),
               source_kind='Rust 1.95.0 ThinLTO placed from disjoint BOLE callers')
    delta['windows'] = [row]
    delta['evidence_sha256'][path] = digest(placed)
    if write:
        (HERE/'placed.bin').write_bytes(placed)
    assert (HERE/'placed.bin').read_bytes() == placed
    print('PASS one assets window 461 -> 485 raw out of 485, no mask')
    return delta


if __name__ == '__main__':
    placement(sys.argv[1:] == ['--write'])
