"""Resolve the zero-sized pair reader and its tuple expectation in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from levels import BYTE, bindings, c, edge, fde_extents, lea, sha

ENTRY, REJECT, EXPECT = 0x2814490, 0x264b000, 0x26a13d0
PAIR = 'alt_state_decode::NoVoter, ()'
VT = 0x6435290


def frame_check(t, frame, obj, fn):
    # No LSDA. Compare length, empty augmentation and the entire CFI stream.
    [(i, pos)] = [(i, pos) for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame'
                  for pos, (k, sym, add) in obj.relocs[i].items()
                  if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    b = obj.bytes(i)
    n = struct.unpack_from('<I', b, pos-8)[0] + 4
    if not (frame['lsda'] is None):
        raise AssertionError()
    if not (b[pos-8:pos-4] == t.read(frame['fde'], 4)):
        raise AssertionError()
    if not (b[pos+4:pos+9] == struct.pack('<IB', len(fn[1]), 0)):
        raise AssertionError()
    if not (b[pos+4:pos-8+n] == t.read(frame['fde']+12, n-12)):
        raise AssertionError()
    return dict(frame, cfi_hex=b[pos+9:pos-8+n].hex())


def destination(a, body, r):
    off = r['offset']
    if not (r['addend'] == -4):
        raise AssertionError()
    return a + off + 4 + struct.unpack_from('<i', body, off)[0]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    edge(t, 0x1914770, 0x191497d, 0x194f450)
    edge(t, 0x1914770, 0x1915174, 0x194f450)
    edge(t, 0x194f450, 0x194f97f, ENTRY)
    edge(t, ENTRY, 0x28144d8, REJECT)
    if not (t.read(lea(t, 0x1914f85), 6) == b'vkshvs'):
        raise AssertionError()
    if not (t.read(lea(t, 0x1915290), 3) == b'hvs'):
        raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    def compare(a, size, tag):
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        [(obj, fn)] = [(o, f) for o in objects for f in o.funcs
                       if len(f[1]) == size and tag in f[0] and 'NoVoter' in f[0]]
        name = c.demangle([fn[0]])[0]
        if not (PAIR in name):
            raise AssertionError()
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad):
            raise AssertionError()
        target = t.read(a, size)
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        print(hex(a), hex(a+size), name)
        print('source', sha(fn[1]), 'target', sha(target))
        print('raw', result['raw_equal_bytes'], 'non-reloc', result['equal_non_relocation_bytes'])
        print('fields', *(f"{r['offset']}:{r['type']}:{hex(destination(a, target, r))}" for r in rel))
        return obj, fn, name, target, rel, result, counts, literals

    obj, fn, name, target, rel, result, counts, _ = compare(ENTRY, 129, 'visit_seq')
    if not (BYTE in name and 'MapVisitor' in name):
        raise AssertionError()
    want = [REJECT, 0x642e2b8, 0x64df520]
    bound = bindings(t, obj, fn, ENTRY, target, want)
    if not ('panic_const_add_overflow' in bound[2]['symbol']):
        raise AssertionError()
    eh = frame_check(t, frames[ENTRY], obj, fn)
    print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'])
    # Independently perturb the empty arm, overflow boundary, byte read,
    # result discriminator, and error return. Check every masked operand too.
    for site in (0x281449b, 0x28144a1, 0x28144cc, 0x28144d2, 0x28144e2, 0x28144fe):
        corrupt = bytearray(target)
        corrupt[site-ENTRY] ^= 1
        if not (not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
            raise AssertionError()
    for r in rel:
        corrupt = bytearray(target)
        corrupt[r['offset']] ^= 1
        if not (c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, ENTRY, corrupt, want)
        except AssertionError:
            continue
        raise AssertionError('redirected operand accepted')

    o, f, label, b, fields, _, _, _ = compare(REJECT, 114, 'TupleVisitor')
    if not (label == bound[0]['symbol']):
        raise AssertionError()
    if not ([destination(REJECT, b, r) for r in fields] == [VT, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]):
        raise AssertionError()
    if not (t.rel[0x64dfed0] == 0x5c4f380):
        raise AssertionError()
    if not (t.read(0x44f07a, 15) == b'\x0einvalid type: '):
        raise AssertionError()
    print('rejection CFI', frame_check(t, frames[REJECT], o, f)['cfi_hex'])
    table = f[2][0][2]['st_shndx']
    if not (o.bytes(table) == t.read(VT, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
        raise AssertionError()
    [(off, (kind, method, add))] = o.relocs[table].items()
    if not ((off, kind, add, t.rel[VT+off]) == (24, 1, 0, EXPECT)):
        raise AssertionError()
    owner, fmt, _, code, fix, _, _, literals = compare(EXPECT, 25, 'TupleVisitor')
    if not (owner is o and method['st_shndx'] == fmt[3] and method['st_value'] == fmt[4]):
        raise AssertionError()
    if not (destination(EXPECT, code, fix[0]) == 0x5f3f54):
        raise AssertionError()
    if not (b'a tuple of size 2' in literals):
        raise AssertionError()
    print('tuple vtable', hex(VT), 'slot', off, 'literal', hex(0x5f3f54), literals[0].decode())
    print('six byte mutations and three redirections rejected')
    row = dict(start=ENTRY, end=t.fde[ENTRY], caller='0x194f450', call_site='0x194f97f',
               component='foundation', dependency=None, rust_symbol=name,
               symbol='SmallMap<NoVoter, ()>::visit_seq zero-sized pair layout, copied bytes',
               body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=0,
               raw_equal_bytes=result['raw_equal_bytes'], comparison=result, operands=dict(counts),
               relocations=bound, unwind=eh)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(target),
               raw_equal_bytes=result['raw_equal_bytes'], unique_bodies=1, windows=[row])
    for file, data in [('bodies.bin', fn[1]), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
