"""RE-001 #3906. Vote-path membership lookup and its wrapped ring search."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-map-builders-2da6f50'))
from maps import c, controls, edge, fde_extents, lea, linked, sha

START, SEARCH, MEMCMP = 0x2d9a900, 0x24c6070, 0x64dfb50


def frame(t, obj, f, info):
    if not (info['lsda'] is None):
        raise AssertionError()
    [(i, pos)] = [(i, x) for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame'
                  for x, (k, sym, add) in obj.relocs[i].items()
                  if k == 2 and sym['st_shndx'] == f[3] and add == f[4]]
    data = obj.bytes(i)
    base = pos - 8
    cie = pos - 4 - struct.unpack_from('<I', data, pos-4)[0]
    if not (data[cie:cie+24] == t.read(info['cie'], 24)):
        raise AssertionError()
    addr = info['fde']
    n, back, delta = struct.unpack('<IIi', t.read(addr, 12))
    if not (addr+4-back == info['cie'] and addr+8+delta == info['start']):
        raise AssertionError()
    m = struct.unpack_from('<I', data, base)[0]
    if not (m-n in (0, 4)):
        raise AssertionError()
    if not (data[base+12:base+4+n] == t.read(addr+12, n-8)):
        raise AssertionError()
    if not (data[base+4+n:base+4+m] == bytes(m-n)):
        raise AssertionError()
    if not (data[pos+4:pos+9] == struct.pack('<IB', len(f[1]), 0)):
        raise AssertionError()
    print('FDE', hex(addr), 'extra source nops', m-n, 'CFI', t.read(addr+17, n-13).hex())
    return dict(info, cfi_hex=t.read(addr+17, n-13).hex(), extra_source_nops=m-n)


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    elf = c.ELFFile(io.BytesIO(t.raw))
    section = elf.get_section_by_name('.rela.dyn')
    [slot] = [r for r in section.iter_relocations() if r['r_offset'] == MEMCMP]
    if not ((slot['r_info_type'], slot['r_addend']) == (6, 0)):
        raise AssertionError()
    if not (elf.get_section(section['sh_link']).get_symbol(slot['r_info_sym']).name == 'memcmp'):
        raise AssertionError()
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    if not (frames[0x28cd7a0]['end'] > 0x28d5e01):
        raise AssertionError()
    table = lea(t, 0x28cd7cf)
    if not (table == 0x5fc024):
        raise AssertionError()
    if not (table + struct.unpack('<i', t.read(table+43*4, 4))[0] == 0x28cde90):
        raise AssertionError()
    edge(t, 0x28cd7a0, 0x28cdeb1, START)
    edge(t, 0x28cd7a0, 0x28cdecd, 0x243e180)
    if not (t.read(0x28cdeb6, 4).hex() == '84c00f85'):
        raise AssertionError()
    if not (0x28cdebe + struct.unpack('<i', t.read(0x28cdeba, 4))[0] == 0x28d5e01):
        raise AssertionError()
    for a, n in [(0x28cd7b1, 46), (0x28cde90, 71), (START, 226)]:
        print(hex(a), t.read(a, n).hex())
    models = []
    for path in sorted(root.glob('membership.*.rcgu.o')):
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        obj = c.Obj(path)
        models.extend((obj, fn) for fn in obj.funcs)
    [(unit, main)] = [(o, f) for o, f in models if c.demangle([f[0]])[0] == 'membership::contains']
    [(child, search)] = [(o, f) for o, f in models if f[0] == main[2][1][2].name]
    if not ('binary_search_by' in search[0]):
        raise AssertionError()
    results = {}
    for a, obj, f, size, targets in [
        (SEARCH, child, search, 455, [MEMCMP]*5), (START, unit, main, 226, [MEMCMP, SEARCH])
    ]:
        if not (a+len(f[1]) == a+size == frames[a]['end'] == t.fde[a]):
            raise AssertionError()
        name = c.demangle([f[0]])[0]
        body, fields = t.read(a, size), c.rows_for(f)
        diff = c.byte_progress.compare(f[1], body, fields)
        if not (diff['relocation_qualified'] and linked(a, body, fields) == targets):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, obj, f, a)
        if not (not bad):
            raise AssertionError()
        print(hex(a), hex(a+size), name, sha(f[1]), sha(body), diff)
        for dest, r, (x, kind, sym, add) in zip(targets, fields, f[2], strict=True):
            if not (kind == (9 if dest == MEMCMP else 4) and add == -4):
                raise AssertionError()
            if not (sym.name == ('memcmp' if dest == MEMCMP else search[0])):
                raise AssertionError()
            print(x, kind, add, dest-a-x-4, hex(dest))
            r.update(destination=hex(dest), symbol=c.demangle([sym.name])[0])
        eh = frame(t, obj, f, frames[a])
        results[a] = dict(start=a, end=a+size, symbol=name, rust_symbol=name, comparison=diff,
                          raw_equal_bytes=diff['raw_equal_bytes'], operands=dict(counts),
                          body_sha256=sha(f[1]), target_body_sha256=sha(body), relocations=fields, unwind=eh)
    controls(t, START, body, main[1], fields, targets)
    row = results[START]
    row.update(component='foundation', dependency=None, offset=0, caller='0x28cd7a0',
               call_site='0x28cdeb1', helper=results[SEARCH],
               symbol='L1Map membership, 20-byte key and 32-byte value layout')
    doc = dict(target_sha256=c.SHA, crate='membership', windows_total=1, bytes_total=226,
               raw_equal_bytes=row['raw_equal_bytes'], unique_bodies=1, windows=[row])
    return {'bodies.bin': main[1], 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
