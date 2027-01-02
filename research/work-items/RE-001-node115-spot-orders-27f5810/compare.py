"""RE-001 #3906. Bind the two spot order readers to the #115 spot_books branch."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
from compare import BYTE, JSON, c, compare, edge, fde_extents, imports, sha

LAYOUT = 'alt_state_decode::Oid, alt_state_decode::book::UntriggeredOrder<alt_state_decode::book::SpotMarket>'
CASES = {
    0x27f5810: (956, 0x197ea70, 0x197ef68, 0x264f170, BYTE),
    0x280e570: (648, 0x2d8d6c0, 0x2d8d7b1, 0x1dc5ef0, JSON),
}
# Each adjacent pair of FDE starts has the intervening direct call site.
SPOT_BYTES = (
    0x1850600, 0x1851a47, 0x17bd5f0, 0x17bd878, 0x267f4e0, 0x267f5a6,
    0x1b68ce0, 0x1b6938c, 0x1ba3070, 0x1ba3253, 0x27fcbc0, 0x27fccf9,
    0x1925700, 0x1925c14, 0x23fade0, 0x23fadf2, 0x194c500, 0x194c8f8, 0x197ea70,
)
SPOT_JSON = (
    0x1d7f620, 0x1d81c9b, 0x1e38090, 0x1e38152, 0x267d380, 0x267d449,
    0x1f18c40, 0x1f194c4, 0x2d63b70, 0x2d63c61, 0x280bf20, 0x280c001,
    0x1dd3330, 0x1dd362e, 0x1f3ff10, 0x1f40441, 0x22a8540, 0x22a862f, 0x2d8d6c0,
)
PERP_BYTES = (
    0x19fd1b0, 0x19fd487, 0x17f8210, 0x17f8498, 0x2683890, 0x2683956,
    0x1adb670, 0x1adbd1c, 0x1b01c70, 0x1b01e53, 0x2801cf0, 0x2801e29,
    0x191f8e0, 0x191fdf4, 0x23faf80, 0x23faf92, 0x1a31200, 0x1a315f8,
    0x18ed510, 0x18eda08, 0x28010b0,
)
PERP_JSON = (
    0x1ee7330, 0x1ee79a8, 0x1e326f0, 0x1e327b2, 0x2677580, 0x2677649,
    0x1f71600, 0x1f71e84, 0x2d85190, 0x2d85281, 0x2820ab0, 0x2820b91,
    0x1dc08c0, 0x1dc0bbe, 0x1ea4410, 0x1ea4941, 0x22a2b50, 0x22a2c3f,
    0x2d59440, 0x2d59531, 0x27d4000,
)


def lea(t, site):
    ins = t.read(site, 7)
    if not (ins[0] in (0x48, 0x4c) and ins[1] == 0x8d and ins[2] & 0xc7 == 5):
        raise AssertionError()
    return site + 7 + struct.unpack_from('<i', ins, 3)[0]


def paths(t):
    for chain in (SPOT_BYTES, SPOT_JSON, PERP_BYTES, PERP_JSON):
        for i in range(0, len(chain)-1, 2):
            edge(t, *chain[i:i+3])
        print('direct calls', ' '.join(map(hex, chain)))
    # Occupied field branches to the spot_books diagnostic. Fallthrough reads Books.
    if not (t.read(0x1851a2a, 6) == b'\x0f\x85' + struct.pack('<i', 0x1858ac0 - 0x1851a30)):
        raise AssertionError()
    if not (t.read(0x1851a37, 16) == bytes.fromhex('488dbc24f80b0000b9050000004c89ee')):
        raise AssertionError()
    if not (t.read(0x1858ad7, 4) == struct.pack('<I', 10)):
        raise AssertionError()
    # JSON checks the same field, skips whitespace and tests for a colon.
    if not (t.read(0x1d803d1, 6) == b'\x0f\x85' + struct.pack('<i', 0x1d890e1 - 0x1d803d7)):
        raise AssertionError()
    if not (t.read(0x1d890f8, 4) == struct.pack('<I', 10)):
        raise AssertionError()
    if not (t.read(0x1d80400, 14) == bytes.fromhex('48bf0026000001000000480fa3f7')):
        raise AssertionError()
    if not (t.read(0x1d8040e, 6) == b'\x0f\x83' + struct.pack('<i', 0x1d81c79 - 0x1d80414)):
        raise AssertionError()
    if not (t.read(0x1d81c79, 4) == bytes.fromhex('4883fe3a')):
        raise AssertionError()
    for site, literal in [
        (0x1858ac0, b'spot_books'), (0x1851a30, b'Books'), (0x1d890e1, b'spot_books'),
        (0x1b6aa6d, b'user_states'), (0x1f1a120, b'user_states'),
        (0x19fdf9c, b'booksfunding_trackertwap_trackerperp_to_annotationstruct PerpDex'),
        (0x1ee7f56, b'booksfunding_trackertwap_trackerperp_to_annotationstruct PerpDex'),
        (0x23fc861, b'TriggerOrder'), (0x23fc96e, b'TrailingStopOrder'),
    ]:
        if not (t.read(lea(t, site), len(literal)) == literal):
            raise AssertionError()
    edge(t, 0x1dc5ef0, 0x1dc6094, 0x23fc6e0)
    for site, vt in [(0x264f194, 0x6434130), (0x1dc60ff, 0x64214d8)]:
        if not (lea(t, site) == vt and c.expecting(t, vt)[0].startswith(b'a tuple of size 2')):
            raise AssertionError()
    if not (t.read(0x27f5833, 6) == bytes.fromhex('483d') + struct.pack('<I', (1 << 20) // 224)):
        raise AssertionError()
    if not (t.read(0x2d9e110, 7) == bytes.fromhex('483b91e0000000')):
        raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()


def core_drop(t, deps):
    # This 62-byte callee falls below the general census size filter.
    a = 0x27838c0
    readers = json.loads((HERE / 'census.json').read_bytes())['windows']
    [want] = {r['symbol'] for w in readers for r in w['relocations'] if r['destination'] == hex(a)}
    if not ('OrderCore<alt_state_decode::book::SpotMarket>' in want):
        raise AssertionError()
    target = t.read(a, t.fde[a]-a)
    if not (len(target) == 62):
        raise AssertionError()
    matches = set()
    for path in c.objects(deps, 'map_rows'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if len(fn[1]) != 62 or c.demangle([fn[0]])[0] != want:
                continue
            if not (not c.operand_check(t, obj, fn, a)[1]):
                raise AssertionError()
            rows = c.rows_for(fn)
            if not ([(r['offset'], r['type'], r['addend']) for r in rows] == [(25, 9, -4), (56, 9, -4)]):
                raise AssertionError()
            for off, _, sym, _ in fn[2]:
                if not (sym.name == '_rjem_sdallocx'):
                    raise AssertionError()
                if not (a + off + 4 + struct.unpack_from('<i', target, off)[0] == 0x64df4a0):
                    raise AssertionError()
            diff = c.byte_progress.compare(fn[1], target, rows)
            if not (diff['relocation_qualified']):
                raise AssertionError()
            matches.add((sha(fn[1]), diff['raw_equal_bytes']))
    [(digest, raw)] = matches
    print('OrderCore drop', hex(a), len(target), 'raw', raw, 'sha256', digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = c.Target()
    print('node115', c.SHA)
    paths(target)
    imports(target)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(target.raw)[1]}
    negative = {JSON: (0x27d4000, 0x1dd1840), BYTE: (0x28010b0, 0x2650050)}
    compare(args, HERE, target, frames, CASES, LAYOUT, 0x64e6890, 0x2d9e0c0,
            negative, 0x64e67c0, 0x2d9de90)
    core_drop(target, args.deps)
