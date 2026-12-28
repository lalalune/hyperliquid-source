"""RE-009 #3910. Place the column-family sort's Rust unwind records."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

assert __debug__
base = Path(__file__).resolve().parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    q = runpy.run_path(str(base/'family-quicksort/replay.py'))
assert log.getvalue() == (base/'family-quicksort/offline.log').read_text(encoding="utf-8")
f = q['f']
f.report()
print('family-quicksort log verified', f.sha(log.getvalue().encode()))
header = 0xb9ea40
assert f.raw[header:header+12] == struct.pack('<4siI', bytes.fromhex('011b033b'),
                                               0xca6ed8-header-4, 135313)
seen = {}


def check(a, data):
    target = f.raw[a:a+len(data)]
    print(hex(a), 'placed', data.hex(), 'target', target.hex(), flush=True)
    assert data == target
    for k in range(len(data)):
        bad = bytearray(data)
        bad[k] ^= 1
        assert bad != target
    assert seen.setdefault(a, len(data)) == len(data)


def word(b, at):
    return struct.unpack_from('<I', b, at)[0]


def record(b, at):
    return bytearray(b[at:at+4+word(b, at)])


def frame(a, index, item, pad):
    e, s = item
    end, addr, lsda = f.r['fde'][a]
    assert len(f.extent(a)) == len(s.data())
    print(s.name, hex(a), f.sha(s.data()), index)
    check(header+12+8*index, struct.pack('<ii', a-header, addr-header))
    eh = e.get_section_by_name('.eh_frame').data()
    symtab = e.get_section_by_name('.symtab')
    refs = {}
    for r in e.get_section_by_name('.rela.eh_frame').iter_relocations():
        sym = symtab.get_symbol(r['r_info_sym'])
        assert r['r_info_type'] == 2 and r['r_addend'] == sym['st_value'] == 0
        refs[r['r_offset']] = sym.name or e.get_section(sym['st_shndx']).name
    off, = [k-8 for k, name in refs.items() if name == s.name]
    body = record(eh, off)
    start = off+4-word(body, 4)
    cie = record(eh, start)
    parent = 0x103d604 if lsda else 0xca6ed8
    print('object', hex(start), cie.hex(), hex(off), body.hex(), 'NOP padding', pad)
    assert word(body, 8) == 0 and word(body, 12) == end-a
    assert [k-off for k in sorted(refs) if off <= k < off+len(body)] == ([8,17] if lsda else [8])
    if lsda:
        assert refs[off+17] == '.gcc_except_table.'+s.name[6:]
        assert word(body, 17) == 0
        struct.pack_into('<i', body, 17, lsda-addr-17)
        assert refs[start+19] == 'DW.ref.rust_eh_personality' and word(cie, 19) == 0
        ptr, = e.get_section_by_name('.rela.data.DW.ref.rust_eh_personality').iter_relocations()
        assert ptr['r_info_type'] == 1 and ptr['r_addend'] == ptr['r_offset'] == 0
        assert symtab.get_symbol(ptr['r_info_sym']).name == 'rust_eh_personality'
        slot = 0x64efa28
        assert f.slots[slot] == 0x5cad7b0
        print('personality', hex(slot), hex(f.slots[slot]), 'LSDA', hex(lsda))
        struct.pack_into('<i', cie, 19, slot-parent-19)
    check(parent, cie)
    if pad < 0:
        assert body[pad:] == bytes(-pad)
        del body[pad:]
    else:
        body.extend(bytes(pad))
    struct.pack_into('<IIi', body, 0, len(body)-4, addr+4-parent, a-addr-8)
    check(addr, body)
    assert addr+4+word(f.raw, addr) == addr+len(body)
    wrong = bytearray(body)
    struct.pack_into('<i', wrong, 4, addr+4-(0xca6ed8 if lsda else 0x103d604))
    assert wrong != f.raw[addr:addr+len(body)]


def original(key):
    item, = [(e,s) for e,s in q['original'] if key in s.name]
    return item


frame(0x5c3fd30, 121172, q['quick'], 0)
frame(0x5c3fa30, 121170, original('sort4_stable'), 0)
frame(0x5c411d0, 121180, original('median3_rec'), -4)
frame(0x5c41840, 121189, original('5drift4sort'), 0)
frame(0x5c3fc00, 121171, original('insertion_sort_shift'), 0)
frame(0x5c41320, 121181, original('driftsort_main'), 4)
print('unique records', len(seen), 'placed bytes and rejected mutations', sum(seen.values()))
