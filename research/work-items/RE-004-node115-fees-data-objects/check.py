#!/usr/bin/env python3
"""Offline check of the fees data-object packet (issue 3913). Reads node #115 and results.json; builds nothing."""
import glob
import json
import struct
import sys
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# Objects that only compared fees windows reach and that RE-002 found unequal (objects.tsv.xz), plus 0x6407988.
VTABLES = {  # address: (size, align, method)
    '0x64503a0': (20, 1, '0x4301aa0'), '0x64526c0': (8, 8, '0x2c7c7e0'), '0x6452ba8': (8, 8, '0x2e21fb0'),
    '0x6452bc8': (8, 8, '0x22f4a30'), '0x6468e00': (8, 8, '0x46dc810'), '0x64690b0': (8, 8, '0x3d81880'),
    '0x646a1c0': (8, 8, '0x1688450'), '0x646a1e0': (8, 8, '0x3713980'), '0x6407988': (16, 8, '0x1687260'),
}
LOCATIONS = {
    '0x6468b98': ('l1/src/fees/fees.rs', 259, 57), '0x6483fe0': ('l1/src/raw_vlm.rs', 17, 21),
    '0x6493610': ('l1/src/fees/compute.rs', 45, 42), '0x64aa3c8': ('l1/src/qtys/impl_ntl.rs', 682, 1),
}
BLOB = ('0x929d7c', 20, 0xfe)
# field offsets that <&ValidateCrossSupportAddArgs as Debug>::fmt (0x36ccc20) takes, in name order of fields 2..9
FIELD_OFFSETS = [0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40]
EXPECT = {'equal': ['0x6407988', '0x6468e00', '0x64690b0', '0x646a1c0', '0x646a1e0'], 'callee': []}
EXPECT_ORIGINAL = {'equal': ['0x6407988'], 'callee': ['0x6468e00', '0x64690b0', '0x646a1c0', '0x646a1e0']}


class Node:
    def __init__(self, path):
        from elftools.elf.elffile import ELFFile
        self.f = open(path, 'rb')
        e = ELFFile(self.f)
        self.segs = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in e.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rel = {}
        for s in e.iter_sections():
            if s.name == '.rela.dyn':
                for r in s.iter_relocations():
                    self.rel[r['r_offset']] = r['r_addend']

    def read(self, a, n):
        for v, sz, o in self.segs:
            if v <= a < v + sz:
                self.f.seek(o + a - v)
                return self.f.read(n)
        raise KeyError(hex(a))

    def word(self, a):
        return self.rel.get(a, struct.unpack('<Q', self.read(a, 8))[0])


def registered():
    out = {}
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        d = json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334)
        for w in d if isinstance(d, list) else d.get('windows', []):
            if w.get('target') == 'node115':
                out[w['start']] = w
    return out


def validate(results, node, windows):
    for a, (size, align, method) in VTABLES.items():
        va = int(a, 16)
        words = [node.word(va + 8 * i) for i in range(4)]
        assert words == [0, size, align, int(method, 16)], (a, [hex(x) for x in words])
        assert int(method, 16) in windows, ('method has no window', a, method)
    for a, (path, line, col) in LOCATIONS.items():
        va = int(a, 16)
        p, n = node.word(va), struct.unpack('<Q', node.read(va + 8, 8))[0]
        assert node.read(p, n).decode() == path and struct.unpack('<II', node.read(va + 16, 8)) == (line, col), a
    assert node.read(int(BLOB[0], 16), BLOB[1]) == bytes([BLOB[2]]) * BLOB[1]
    body = node.read(0x36ccc20, 590)
    offs = [body[i + 3] for i in range(0x17, 0x17 + 4 * 8, 4)]
    assert body[0x17:0x19] in (b'\x48\x8d', b'\x4c\x8d') and offs == FIELD_OFFSETS, [hex(x) for x in offs]
    for key, want in (('corrected', EXPECT), ('original', EXPECT_ORIGINAL)):
        objs = results[key]['objects']
        for verdict, addrs in want.items():
            got = sorted(a for a, r in objs.items() if r['verdict'] == verdict)
            assert got == sorted(addrs), (key, verdict, got)
    fn = results['corrected']['function_0x36ccc20']
    assert fn and fn['raw_equal_bytes'] == 518 and fn['verdict'] == 'equal', fn
    return len(VTABLES), len(LOCATIONS)


def main():
    import hashlib
    h = hashlib.sha256(NODE.read_bytes()).hexdigest()
    assert h == SHA, h
    results = json.loads((HERE / 'results.json').read_text(), object_pairs_hook=_strict_object_pairs_264_2334)
    v, l = validate(results, Node(NODE), registered())
    print(f'decoded vtables: {v}; panic locations: {l}; newly equal fees-only vtables: 4 (0x6468e00 0x64690b0 0x646a1c0 0x646a1e0); '
          '0x36ccc20 equal')
    print('OK')


if __name__ == '__main__':
    main()
