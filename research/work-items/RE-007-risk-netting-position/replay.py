"""Compare the child netting position dependency without claiming a second owner."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-007-risk-margin-bin')
from check import elf, frame, need, read_build, uw

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
BUILD = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-O',
         '-Coverflow-checks=yes', '-Ccodegen-units=16', '--emit=obj', str(P/'look.rs')]
ROOT = 0x42051d0
# Object RELA field offset, type, expected operand destination and symbol constraint.
FIELDS = {
    ROOT: [(188, 4, 0x455cb20, 'binary_search_by'),
           (249, 4, 0x420adb0, 'perp_default_leverage_420adb0'),
           (400, 2, 0x64768a8, '.data.rel.ro.'),
           (406, 9, 0x64df830, 'option13unwrap_failed')],
    0x455cb20: [],
    0x420adb0: [(94, 9, 0x64e6dc0, 'margin_table_tier_lookup'),
                (399, 2, 0x64768a8, '.data.rel.ro.'),
                (405, 9, 0x64df830, 'option13unwrap_failed')],
}


def placed(addr, code, rel):
    out = bytearray(code)
    for (off, kind, dest, needle), r in zip(FIELDS[addr], rel, strict=True):
        need((off, kind, 4, -4) == tuple(r[k] for k in ('offset', 'kind', 'width', 'addend'))
             and needle in r['symbol'] and code[off:off+4] == bytes(4), 'object field')
        struct.pack_into('<i', out, off, dest - (addr + off + 4))
    return bytes(out)


def location(obj, name):
    with obj.open('rb') as f:
        o = ELFFile(f)
        section = o.get_section_by_name(name)
        data = section.data()
        rs = o.get_section_by_name('.rela'+name)
        r, = rs.iter_relocations()
        need(r['r_offset'] == 0 and r['r_info_type'] == 1, 'Location ABS64')
        s = o.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
        i = r['r_addend'] + s['st_value']
        n, line, col = struct.unpack('<QII', data[8:])
        path = o.get_section(s['st_shndx']).data()[i:i+n].decode()
        need(path.endswith(('look.rs','assets_wave2.rs')), 'Location file')
        print('source Location', path, line, col)


def build(directory):
    subprocess.run(BUILD + ['--out-dir', directory], check=True)
    return read_build(Path(directory), 'look')


def compare(addr, name, builds, target, node):
    (src, rel, obj), (code, rel2, obj2) = [b[name] for b in builds]
    need((src, rel) == (code, rel2), 'repeat build')
    raw = target.read(addr, target.fde_extent(addr))
    result = elf.bp.compare(src, raw, elf.strip(rel))
    need(result['raw_equal'] or result['relocation_qualified'], 'text')
    need(placed(addr, src, rel) == raw, 'whole body placement')
    print(hex(addr), name, 'length', len(raw), 'raw', result['raw_equal_bytes'],
          'outside', result['equal_non_relocation_bytes'], 'placed', len(raw))
    print('target', raw.hex())
    print('object', src.hex())
    for r, (_, _, dest, _) in zip(rel, FIELDS[addr], strict=True):
        off = r['offset']
        need(addr + off + 4 + struct.unpack_from('<i', raw, off)[0] == dest, 'destination')
        print(r, 'destination', hex(dest))
        if r['kind'] == 2:
            location(obj, r['symbol'])
    a, b = frame(obj, name), node.frame(addr)
    need(a == frame(obj2, name) and a['range'] == len(src), 'frame reproducibility')
    for k in ('range', 'cie', 'lsda', 'personality', 'filters', 'types', 'sites'):
        need(a[k] == b[k], k)
    need(a['cfa'].rstrip(bytes(1)) == b['cfa'].rstrip(bytes(1)), 'CFA')
    print('FDE', hex(b['fde']), 'CIE', a['cie'].hex(), 'CFA', a['cfa'].hex(),
          b['cfa'].hex(), 'LSDA', b['lsda'])
    for i in range(len(src)):
        bad = bytearray(src)
        bad[i] ^= 1
        try:
            same = placed(addr, bad, rel) == raw
        except ValueError:
            same = False
        need(not same, 'mutation accepted')
    print('rejected one bit per byte', len(src))


def main():
    t, node = elf.Target(), uw.load_target()
    print('RE-007 #3916 node #115', elf.TARGET_SHA256)
    print('build twice', *BUILD, '--out-dir <temporary directory under work>')
    call = t.read(0x469ba65, 6)
    need(call[:2] == b'\xff\x15' and
         0x469ba6b + struct.unpack_from('<i', call, 2)[0] == 0x64e7b48, 'caller')
    print('0x469ba65', call.hex())
    sec = t.secs['.rela.dyn']
    dyn = {o:v for o,k,v in struct.iter_unpack('<QQq', elf.rodata(t,sec['addr'],sec['size'])) if k==8}
    for slot, dest in [(0x64e7b48,ROOT), (0x64e6dc0,0x3c43150),
                       (0x64768a8,0x437df7), (0x64df830,0x1680c10)]:
        need(dyn[slot] == dest, 'RELATIVE')
        print('RELATIVE', hex(slot), hex(dest))
    need(elf.rodata(t,0x437df7,19) == b'l1/src/perp_meta.rs' and
         struct.unpack('<QII',elf.rodata(t,0x64768b0,16)) == (19,163,38), 'Location')
    print('target Location l1/src/perp_meta.rs 163 38')
    with tempfile.TemporaryDirectory(dir='work') as a, tempfile.TemporaryDirectory(dir='work') as b:
        builds = [build(a), build(b)]
        root, = [n for n in builds[0] if '4find17h' in n]
        compare(ROOT, root, builds, t, node)
        for r, (_, _, addr, _) in zip(builds[0][root][1][:2], FIELDS[ROOT][:2], strict=True):
            compare(addr, r['symbol'], builds, t, node)


if __name__ == '__main__':
    main()
