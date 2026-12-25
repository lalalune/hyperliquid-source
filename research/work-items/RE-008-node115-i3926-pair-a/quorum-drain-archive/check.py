"""RE-008 #3926. Check the vote archive after changing the ThinLTO import budget."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(Path(__file__).parent.parent/'quorum-cleanup-dispatch/check.py'))
ctx = old['ctx']
read, refs, w, elf, sha = (ctx[k] for k in ('read', 'relocations', 'w', 'elf', 'sha'))
print('RE-008 #3926 node115', ctx['digest'])
new = w/'a/new'
files = sorted(new.glob('*.o'))
assert len(files) == 6
for path in files+[new/'libvote.rlib']:
    data = path.read_bytes()
    assert data == (w/'b/new'/path.name).read_bytes()
    if path.suffix == '.o':
        print('both', path.name, sha(data))

# Ensure the caller's complete relocation vector survives, including the symbol
# suffix of both normal drains and the two exceptional destructor calls.
rows = [(r['object'], r['section'], int(r['start'], 16)) for r in ctx['doc']['records']]
rows.append((Path(old['owner'].stream.name).name, old['sec'], 0x246e3a0))

def data_section(obj, name):
    section = obj.get_section_by_name(name)
    if section is None:
        (sym,) = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
        section = obj.get_section(sym['st_shndx'])
        assert sym['st_value'] == 0 and sym['st_size'] == section.data_size
    return section


def location(obj, name):
    section = data_section(obj, name)
    (ptr,) = refs(obj, section.name)
    assert ptr[:2] == (0,1) and ptr[3] == 0
    size = struct.unpack_from('<Q', section.data(), 8)[0]+1
    pool = obj.get_section_by_name(ptr[2])
    if pool is None:
        (sym,) = obj.get_section_by_name('.symtab').get_symbol_by_name(ptr[2])
        assert sym['st_value'] == 0 and sym['st_size'] == size
        pool = obj.get_section(sym['st_shndx'])
    return section.data(), pool.data()[:size]


for name, sec, va in rows:
    before = ELFFile((w/'a'/name).open('rb'))
    obj = ELFFile((new/name).open('rb'))
    body = obj.get_section_by_name(sec).data()
    assert body == before.get_section_by_name(sec).data()
    for a, b in zip(refs(before, sec), refs(obj, sec), strict=True):
        if a != b:
            assert va == 0x2387b20 and a[0] in (507,522) and a[1] == 2
            assert a[:2] == b[:2] and a[3] == b[3] == -4
            assert location(before, a[2]) == location(obj, b[2])
            print('same location', a, b, location(obj,b[2])[0].hex())
    print('preserved', hex(va), len(body), sha(body), len(list(refs(obj, sec))))

symbol = old['rela'][2][2]
(st,) = [s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name == symbol]
sec = obj.get_section(st['st_shndx'])
assert st['st_value'] == 0 and st['st_info']['type'] == 'STT_FUNC'
assert list(refs(obj, old['sec'])) == [(119, 4, symbol, -4)]
prior = before.get_section_by_name(sec.name).data()
print('baseline', len(prior), sha(prior), 'candidate', st['st_size'], symbol)
assert len(prior) == 673 and st['st_size'] == sec.data_size == 938
va = 0x2447f90
(fde, entry), = ctx['index'][va]
assert fde == 0x110d3dc
frame = obj.get_section_by_name('.eh_frame').data()
records = list(refs(obj, '.eh_frame'))
(pos,) = [off-8 for off, t, n, a in records if (t,n,a) == (2,sec.name,0)]
ls = sec.name.replace('.text.', '.gcc_except_table.')
assert [r for r in records if pos <= r[0] < pos+80] == [(pos+8,2,sec.name,0),(pos+17,2,ls,0)]
raw = frame[pos:pos+80]
assert struct.unpack_from('<I8xIB', raw) == (76,938,4)
linked = bytearray(raw)
struct.pack_into('<Iii', linked, 4, fde+4-ctx['cleanup'], va-fde-8, 938)
struct.pack_into('<i', linked, 17, 0x21b818-fde-17)
assert linked == read(fde,80)
table = obj.get_section_by_name(ls).data()
assert len(table) == 20 and table == read(0x21b818,20)
print('header', hex(entry), read(entry,8).hex(), 'fde', hex(fde), raw.hex(), linked.hex(), 'lsda', table.hex())

slots = {0x64df4a0:0x635de30, 0x64df830:0x1680c10, 0x642fba8:0x43a956, 0x642fc20:0x43a956}
relatives = [(r['r_offset'],r['r_info'],r['r_addend']) for r in
             elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in slots]
assert sorted(relatives) == sorted((a,8,b) for a,b in slots.items())
print('RELATIVE', [(hex(a),hex(b)) for a,_,b in relatives])
bindings = list(refs(obj, sec.name))
targets = [0x64df4a0]*4+[0x642fba8,0x64df830,0x642fc20,0x64df830]
assert [r[0] for r in bindings] == [229,298,499,904,911,917,926,932]
for (off, kind, name, add), dest in zip(bindings, targets):
    assert add == -4
    print(hex(va+off), kind, name, hex(dest))
    if dest in (0x64df4a0,0x64df830):
        assert kind == 9 and ('je_sdallocx' if dest == 0x64df4a0 else 'unwrap_failed') in name
        assert read(dest,8) == bytes(8)
        continue
    assert kind == 2
    data, source = location(obj, name)
    assert data == read(dest,24) and source == read(slots[dest],96)
    assert source.endswith(b'/collections/btree/navigate.rs\0')
    print('location', data.hex(), source)


def place(operands):
    body = bytearray(sec.data())
    for (off, _, _, add), dst in zip(bindings,operands):
        struct.pack_into('<i',body,off,dst+add-va-off)
    return body


target = read(va,938)
assert place(targets) == target
print('raw', sum(a == b for a,b in zip(sec.data(),target)), sec.data().hex())
print('placed', len(target), sha(target), target.hex())
wrong = targets.copy()
wrong[4], wrong[6] = wrong[6], wrong[4]
assert place(wrong) != target
assert target != read(0x2448340,938)
for i in range(938):
    changed = place(targets)
    changed[i] ^= 1
    assert changed != target
print('rejected swapped panic locations, adjacent same-length iterator and 938 single-byte changes')
