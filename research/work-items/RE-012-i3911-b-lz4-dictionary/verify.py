"""Static allocation checks for the TCP write body in node #115. No byte credit."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
support = runpy.run_path(str(ROOT / 'research/work-items/RE-012-i3911-b-write-sampling/verify.py'))
Image, bp = support['Image'], support['bp']
require = bp.require
START = 0x5ab5be0
SIZE = 4348
CALLS = {
    0x5ab5c8d: (0x64df598, 0x6355900),
    0x5ab5ce8: (0x64df598, 0x6355900),
    0x5ab5d26: (0x64e77a0, 0x477e950),
    0x5ab5e01: (0x64df598, 0x6355900),
    0x5ab5e3f: (0x64e77a8, 0x477f040),
    0x5ab5e5a: (0x64df4a0, 0x635de30),
    0x5ab5e92: (0x64df588, 0x635a7a0),
}


def binding(code, start, slots, site):
    pos = site - start
    require(code[pos:pos+2] == b'\xff\x15', 'indirect call')
    slot = site + 6 + struct.unpack_from('<i', code, pos + 2)[0]
    return slot, slots.get(slot)


def target(code, slots):
    require(len(code) == SIZE, 'poll extent')
    # cmp r12, imm32 followed by a spill and jae to the wide arm
    offset = 0x5ab5cc6 - START
    require(code[offset:offset+3] == b'\x49\x81\xfc' and
            struct.unpack_from('<I', code, offset + 3)[0] == 65535, 'width cutoff')
    branch = 0x5ab5cd2 - START
    require(code[branch:branch+2] == b'\x0f\x83' and
            0x5ab5cd8 + struct.unpack_from('<i', code, branch + 2)[0] == 0x5ab5df1,
            'width branch')
    for addr, length in [(0x5ab5ce8, 8192), (0x5ab5e01, 16384)]:
        require(code[addr-START-10:addr-START] ==
                struct.pack('<BIBI', 0xbf, 1, 0xbe, length), 'calloc arguments')
    calls = {}
    for site, expected in CALLS.items():
        actual = binding(code, START, slots, site)
        require(actual == expected, 'wrong target binding')
        calls[hex(site)] = [hex(v) for v in actual]
    return dict(start=hex(START), size=SIZE, sha256=bp.digest(code), calls=calls)


def native():
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    require(bp.digest(node.data) == support['SHA'], 'target digest')
    return target(node.read(START, node.fdes[START]['end'] - START), node.slots)


def rebuilt(path):
    image = Image(path)
    rows = support['elf']['symtab'](image.data, image.secs)
    symbols = {a: (n, size) for n, k, _, a, size in rows if k == 2 and size}
    start, = [a for a, (n, _) in symbols.items() if '10write_body28_' in n]
    length = image.fdes[start]['end'] - start
    require(symbols[start][1] == length, 'symbol and unwind extent')
    code = image.read(start, length)
    # Locate the unsigned width check independently of the link address.
    cmp = code.index(b'\x49\x81\xff' + struct.pack('<I', 65535))
    require(code[cmp+7:cmp+9] == b'\x0f\x83', 'unsigned width branch')
    wide = cmp + 13 + struct.unpack_from('<i', code, cmp+9)[0]
    offsets = [(cmp-57, '_rjem_calloc')]
    for arm, size in [(cmp+13, 8192), (wide, 16384)]:
        require(code[arm+6:arm+16] == struct.pack('<BIBI', 0xbf, 1, 0xbe, size),
                'rebuilt calloc arguments')
        offsets.extend([(arm+16, '_rjem_calloc'), (arm+61, '_ZN9net_utils3lz414compress_block'),
                        (arm+85, '_rjem_sdallocx')])
    offsets.append((wide+138, '_rjem_realloc'))
    calls = {}
    for off, name in offsets:
        site = start + off
        slot, va = binding(code, start, image.slots, site)
        symbol, size = symbols[va]
        require(symbol.startswith(name), 'wrong rebuilt binding')
        calls[hex(site)] = [hex(slot), hex(va), symbol, size]
    require(len({row[1] for row in calls.values() if 'compress_block' in row[2]}) == 2,
            'two distinct compressors')
    return dict(start=hex(start), size=length, sha256=bp.digest(code), calls=calls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    record = dict(target_sha256=support['SHA'], target=native(), rebuilt=rebuilt(args.binary),
                  credited_bytes=0)
    print(json.dumps(record, indent=2, sort_keys=True))
