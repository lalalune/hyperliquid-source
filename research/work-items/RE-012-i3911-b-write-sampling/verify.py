"""Static #115 lock profile conversion comparison. Only read the two ELFs."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda

# Reuse the transport packet's ELF64 section, symbol and dynamic relocation readers.
elf = runpy.run_path(str(HERE.parent / 'RE-012-node115-rw-tracking-ctor/check.py'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BUILDER, ONCE, CALL, DROP = 0x4784750, 0x47832b0, 0x4784980, 0x47837f0
TABLE = 0x6497668
MUTEX = 0x47835b0
# Expected native destinations and corresponding rebuilt symbol fragments.
GOT = {
    0x64df508: ('memcpy', 'memcpy'),
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
DIRECT = {
    0x47637b0: 'drop_in_place$LT$net_utils..ip_semaphore..observer..Observer',
    0x4763b10: 'hashbrown..raw..RawTable',
    0x4783970: 'drop_in_place$LT$node115_base..daily_liner..DailyLiner',
    MUTEX: 'drop_in_place$LT$lock_api..mutex..Mutex',
    DROP: 'without_sampling',
}
DATA = {0x6497620: 'empty table', 0x6497630: 'empty table + 16', TABLE: 'factory vtable'}
require = bp.require


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.secs = elf['sections'](self.data)
        self.slots = {}
        # Read symbol names from .dynstr only, even in the large stripped PIE.
        names = self.section('.dynstr')
        syms = self.section('.dynsym')
        for section in ('.rela.dyn', '.rela.plt'):
            for off, info, add in struct.iter_unpack('<QQq', self.section(section)):
                kind = info & 0xffffffff
                if kind == 8:
                    self.slots[off] = add
                elif kind in (6, 7):
                    idx, = struct.unpack_from('<I', syms, 24 * (info >> 32))
                    self.slots[off] = names[idx:names.index(b'\0', idx)].decode()
        self.fdes = {r['start']: r for r in eh_frame_records(self.data)[1]}

    def section(self, name):
        sec = self.secs[name]
        return self.data[sec['offset']:sec['offset'] + sec['size']]

    def read(self, va, length):
        return elf['read_va'](self.data, self.secs, va, length)

    def sites(self, va):
        addr = self.fdes[va]['lsda']
        if addr is None:
            return []
        sec = self.secs['.gcc_except_table']
        data = self.read(sec['addr'], sec['size'])
        return decode_lsda(data, addr, sec['addr'])['call_sites']

    def unwind(self, stub):
        code = self.read(stub, 6)
        require(code[:2] == b'\xff\x25', 'expected PLT jump')
        slot = destination(code, stub, 2)
        require(self.slots[slot] == '_Unwind_Resume', 'wrong PLT import')
        return slot


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', code, offset)[0]


def vtable(image, addr, drop, once, call):
    require(image.read(addr + 8, 16) == struct.pack('<QQ', 16, 8), 'factory size/align')
    require(addr + 8 not in image.slots and addr + 16 not in image.slots, 'relocated size')
    for offset, target in [(0, drop), (24, once), (32, call), (40, call)]:
        require(image.slots[addr + offset] == target, 'wrong factory slot')
    return [drop, 16, 8, once, call, call]


def verify_binding(node, build, symbols, kind, n, b):
    if kind == 9:
        expected, name = GOT[n]
        require(node.slots[n] == expected, 'wrong node GOT')
        actual = build.slots[b]
        if isinstance(expected, str):
            require(actual == expected, 'wrong import')
        else:
            require(name in symbols[actual][0], 'wrong GOT function')
        return dict(role=name, target=expected, source=actual)
    if kind == 2:
        return dict(role=DATA[n])
    require(kind == 4, 'unexpected relocation type')
    if n == 0x63f0a50:
        return dict(role='_Unwind_Resume', target_slot=node.unwind(n), source_slot=build.unwind(b))
    require(DIRECT[n] in symbols[b][0], 'wrong direct call')
    if n == MUTEX:
        require('observer..Observer' in symbols[b][0], 'wrong mutex payload')
    return dict(role=symbols[b][0], target_size=node.fdes[n]['end'] - n,
                source_size=symbols[b][1])


def compare(binary):
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    require(bp.digest(node.data) == SHA, 'node #115 digest')
    build = Image(binary)
    symtab = elf['symtab'](build.data, build.secs)
    symbols = {va: (name, size) for name, kind, _, va, size in symtab if kind == 2 and size}
    builder, = [a for a, (name, _) in symbols.items() if '16without_sampling17h' in name]
    call, = [a for a, (name, _) in symbols.items() if '16without_sampling28_' in name]
    drop, = [a for a, (name, _) in symbols.items()
             if 'drop_in_place' in name and 'without_sampling' in name]
    mutex, = [a for a, (name, _) in symbols.items()
              if DIRECT[MUTEX] in name and 'RawMutex$C$net_utils..ip_semaphore..observer..Observer' in name]
    table, = [a for a, target in build.slots.items()
              if target == drop and build.slots.get(a + 40) == call]
    once = build.slots[table + 24]
    require('call_once' in symbols[once][0], 'wrong consuming shim')
    report = dict(target_sha256=SHA, target_vtable=vtable(node, TABLE, DROP, ONCE, CALL),
                  source_vtable=vtable(build, table, drop, once, call), records=[])
    # The lock caller selects the profile at +0x158 and calls the conversion via GOT.
    require(node.read(0x567bb84, 7) == bytes.fromhex('4c8dbe58010000'), 'wrong lock field')
    edge = node.read(0x567bbac, 6)
    require(edge[:2] == b'\xff\x15' and destination(edge, 0x567bbac, 2) == 0x64eb1c0
            and node.slots[0x64eb1c0] == BUILDER, 'wrong conversion')
    rela = build.secs['.rela.text']
    fields = list(struct.iter_unpack('<QQq', build.data[rela['offset']:rela['offset']+rela['size']]))
    blob = bytearray()
    pairs = {}
    for start, va in [(BUILDER, builder), (ONCE, once), (CALL, call), (MUTEX, mutex), (DROP, drop)]:
        name, size = symbols[va]
        end = node.fdes[start]['end']
        require(end - start == size == build.fdes[va]['end'] - va, 'extent mismatch')
        native, code = node.read(start, size), build.read(va, size)
        relocs, bindings = [], []
        for off, info, addend in fields:
            if not va <= off < va + size:
                continue
            k, idx = info & 0xffffffff, info >> 32
            r = dict(offset=off-va, kind=k, addend=addend)
            relocs.append(r)
            n = destination(native, start, off-va)
            b = destination(code, va, off-va)
            require(pairs.setdefault(n, b) == b, 'inconsistent referent')
            binding = verify_binding(node, build, symbols, k, n, b)
            bindings.append(dict(offset=off-va, target_va=n, source_va=b,
                                 link_symbol=symtab[idx][0], **binding))
        result = bp.compare(code, native, relocs)
        require(result['relocation_qualified'], 'non-relocation difference')
        sites = node.sites(start)
        require(sites == build.sites(va), 'LSDA call sites differ')
        report['records'].append(dict(start=start, end=end, source_va=va, symbol=name,
            source_offset=len(blob), source_body_sha256=bp.digest(code),
            target_body_sha256=bp.digest(native), relocations=relocs, bindings=bindings,
            call_sites=sites, comparison=result))
        blob.extend(code)
    require(set(pairs) == GOT.keys() | DATA.keys() | DIRECT.keys() | {0x63f0a50}
            and len(set(pairs.values())) == len(pairs), 'referent census')
    require(pairs[TABLE] == table and pairs[DROP] == drop and pairs[MUTEX] == mutex, 'wrong factory')
    require(pairs[0x6497630] == pairs[0x6497620] + 16, 'wrong empty table extent')
    for image, a in [(node, 0x6497620), (build, pairs[0x6497620])]:
        require(elf['empty_table'](image.data, image.secs, image.slots, a), 'wrong empty table')
    return report, blob


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, blob = compare(args.binary)
    for name, data in [('records.json', json.dumps(report, indent=2)), ('rebuilt.hex', blob.hex())]:
        if args.write:
            (HERE / name).write_text(data + '\n')
        else:
            require((HERE / name).read_text() == data + '\n', name + ' differs')
    for record in report['records']:
        result = record['comparison']
        print(hex(record['start']), 'size', result['bytes'], 'raw', result['raw_equal_bytes'],
              'relocations', len(record['bindings']), 'LSDA rows', len(record['call_sites']))
