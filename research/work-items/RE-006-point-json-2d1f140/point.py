"""Rebuild the pretty-JSON Point writer. Retain the two unresolved entry calls."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
BASE = ITEMS/'RE-006-node115-orderbook-hyperliquidity-points'
REL = (ITEMS/HERE.name).as_posix()
PREFIX = 'node115-re006-point-json-'
sys.path.insert(0, str(ITEMS/'RE-006-twap-duration-391ac90'))
from writers import SHA, Target, census, equal, frame, instructions, sha

reader = runpy.run_path(str(ITEMS/'RE-001-node115-residual-twap-json/check.py'))
# Point, its MessagePack counterpart, OrderSzPoints, intermediate writer
PATHS = [(0x2d1f140, 0x2d1f030, 0x2d1f590, 0x25a7f70),
         (0x38bcbf0, 0x38bce40, 0x38bd250, 0x46424c0),
         (0x5187f40, 0x5188190, 0x5188470, 0x5087b50)]


def paired():
    roots = [Path('work/i83/point-'+s+'/release/deps') for s in 'ab']
    objects, refs, helpers = [], {}, {}
    files = sorted(roots[0].glob('hyp-*.hyp.*rcgu.o'))
    assert files
    for path in files:
        other = roots[1]/path.name
        assert not path.samefile(other) and path.read_bytes() == other.read_bytes()
        obj = census.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                refs[sym.name] = (obj, sym)
        for fn in obj.funcs:
            if '..Point$GT$9serialize' in fn[0]:
                objects.append((obj, fn))
            helpers[fn[0]] = fn
    print('paired hyp CGUs', len(files))
    (obj, fn), = objects
    assert len(fn[1]) == 589 and len(fn[2]) == 14
    return obj, fn, refs, helpers


def verify():
    print('node115', SHA)
    t = Target()
    obj, fn, refs, helpers = paired()
    name, raw, fields, _, _ = fn
    print(name, sha(raw))
    rela = t.elf.get_section_by_name('.rela.dyn')
    syms = t.elf.get_section(rela['sh_link'])
    rel = {a: (i & 0xffffffff, d, syms.get_symbol(i >> 32).name if i >> 32 else '')
           for a,i,d in struct.iter_unpack('<QQq', rela.data())}
    slots = reader['SLOTS']
    for slot, binding in slots.items():
        equal(rel[slot], binding)
    sec = t.elf.get_section_by_name('.data.rel.ro')
    records, windows, blob = [], [], bytearray()
    for a, mp, outer, mid in PATHS:
        equal((len(t.code(outer)), len(t.code(mid)), len(t.code(mp))), (573,974,272))
        equal(instructions(t, outer)[0x91], ('call', hex(mid)))
        equal(instructions(t, mid)[0x1af], ('call', hex(a)))
        print('edges', hex(outer+0x91), hex(mid), hex(mid+0x1af), hex(a), hex(a+589))
        target = t.code(a)
        equal(len(target), len(raw))
        frame(t, obj, fn, a)
        def destination(p, i):
            return p+i+4+struct.unpack_from('<i', t.code(p), i)[0]
        # Predict using the sibling key loads, the parent and earlier slot evidence.
        reserve = destination(outer, 0x15d)
        equal(instructions(t, outer)[0x15c], ('call', hex(reserve)))
        layout = {92: destination(mp, 124), 138: destination(mp, 182),
                  566: destination(outer, 0x226), 579: destination(outer, 0x233),
                  289: 0x64df508, 479: 0x64e0b08, 572: 0x64df520, 585: 0x64df848,
                  **dict.fromkeys((365,449,511,550), reserve)}
        left, all_fields, out = [], [], bytearray(raw)
        for i, k, sym, add in fields:
            equal((add, raw[i:i+4]), (-4, bytes(4)))
            row = dict(offset=i, width=4, kind=k, addend=add, symbol=sym.name)
            all_fields.append(row)
            if i in (108,154):
                equal(k, 4)
                assert 'serialize_entry' in sym.name
                left.append(row)
                dst = destination(a,i)
                equal(instructions(t,a)[i-1], ('call', hex(dst)))
                if i == 108:
                    # The middle entry delegates the copy along with formatting.
                    middle = a == 0x38bcbf0
                    number, pairs = {
                        0x2d1f140:(0x243c060,0x5ee1da), 0x38bcbf0:(0x37be790,0x7a1643),
                        0x5187f40:(0x595a3b0,0x9382e7)}[a]
                    equal(instructions(t,dst)[0x4b if middle else 0x5e], ('call', hex(number)))
                    site = 0x30 if middle else 0x22
                    equal(instructions(t,number)[site][0], 'lea')
                    equal(destination(number, site+3), pairs)
                    equal(t.read('.rodata', pairs, 200), b''.join(f'{j:02}'.encode() for j in range(100)))
                    copy, off = (number, 0x160) if middle else (dst, 0x8b)
                    equal(instructions(t,copy)[off][0], 'call')
                    equal(destination(copy, off+2), 0x64df508)
                    print('o entry',hex(dst),'number',hex(number),'pairs',hex(pairs),'memcpy',hex(copy+off))
                print('unplaced', i, hex(dst), 'target', len(t.code(dst)), 'object', len(helpers[sym.name][1]))
                continue
            dst = layout[i]
            if k == 2:
                home, s = refs[sym.name]
                if i in (92,138):
                    value = home.bytes(s['st_shndx'])[s['st_value']:][:s['st_size']]
                    equal(value, b'o' if i == 92 else b'p')
                    equal(t.read('.rodata', dst, 1), value)
                else:
                    coord = (2022 if i == 566 else 2032, 9)
                    reader['location'](home.st.elffile, sym.name, coord)
                    equal(struct.unpack_from('<QQII', sec.data(), dst-sec['sh_addr']), (0,59,*coord))
                    equal(rel[dst], (8, 0x449ad3, ''))
                    assert t.read('.rodata', 0x449ad3, 59).endswith(b'/serde_json/src/ser.rs')
            elif k == 4:
                assert 'reserve_and_handle' in sym.name
                equal(len(t.code(dst)), 142)
                equal(instructions(t,a)[i-1], ('call', hex(dst)))
            else:
                equal(k, 9)
                assert dst in slots
                assert {289:'memcpy',479:'syntax',572:'add_overflow',585:'sub_overflow'}[i] in sym.name
            struct.pack_into('<i', out, i, dst+add-a-i)
            print('placed', i, k, hex(dst))
        assert len(left) == 2
        compare = census.byte_progress.compare
        before = compare(raw, target, all_fields)
        after = compare(out, target, left)
        assert before['relocation_qualified'] and after['relocation_qualified']
        for i in [0,588,*layout]:
            corrupt = bytearray(out)
            corrupt[i] ^= 1
            assert not compare(corrupt, target, left)['relocation_qualified']
        for bad in (out[:-1],out+b'\0'):
            try:
                compare(bad,target,left)
            except ValueError as e:
                assert 'extent' in str(e)
            else:
                raise AssertionError('accepted wrong extent')
        assert not compare(out, t.code(PATHS[(len(records)+1)%3][0]), left)['relocation_qualified']
        print('raw and placed', before['raw_equal_bytes'], after['raw_equal_bytes'], 'of', len(out))
        records.append(dict(start=a, end=a+len(raw), source_offset=len(blob), source_body_sha256=sha(out),
                            raw=before['raw_equal_bytes'], placed=after['raw_equal_bytes'],
                            fields=all_fields, predicted=layout, relocations=left))
        windows.append(dict(id=PREFIX+f'{a:x}', label=f'Point::serialize (pretty JSON, {a:#x})',
                            component='orderbook', target='node115', start=a, end=a+len(out),
                            target_body_sha256=sha(target), source_kind='first-party clean-room rebuild',
                            boundary_basis='Complete node #115 FDE and equal-length ThinLTO writer with 12 placed RELAs',
                            source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(out)),
                            evidence=REL+'/README.md', relocations=dict(path=REL+'/records.json',
                            pointer=['records', len(records)-1,'relocations'])))
        blob.extend(out)
    print('rejected 42 bit flips, 6 wrong extents and 3 swapped bodies')
    dump = lambda doc: (json.dumps(doc, indent=1)+'\n').encode()
    for file, data in [('raw.bin',raw), ('bodies.bin',blob),
                       ('records.json',dump(dict(target_sha256=SHA,records=records))),
                       ('windows.json',dump(dict(target=dict(sha256=SHA),windows=windows)))]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        equal((HERE/file).read_bytes(),data)
    if '--register' in sys.argv:
        register = runpy.run_path(str(BASE/'register.py'))['main']
        register.__globals__.update(PACKET=REL, PREFIX=PREFIX)
        register()

if __name__ == '__main__':
    verify()
