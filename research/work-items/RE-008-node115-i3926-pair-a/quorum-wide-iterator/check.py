# SPDX-License-Identifier: MIT
"""Trace the wide voter projection in the rebuilt quorum archive."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
from elftools.elf.elffile import ELFFile

with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(Path(__file__).parent.parent/'quorum-drain-archive/check.py'))
ctx, files = prior['ctx'], prior['files']
read, refs, elf, sha = (prior[k] for k in ('read','refs','elf','sha'))
print('RE-008 #3926 Linux x86-64', ctx['digest'])
objects = [ELFFile(p.open('rb')) for p in files]


def resolve(name):
    (obj, sym), = [(o, s) for o in objects for s in
                   o.get_section_by_name('.symtab').get_symbol_by_name(name) or []
                   if isinstance(s['st_shndx'], int)]
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
    assert sym['st_size'] == sec.data_size
    print('definition', name, sec.name, sec.data_size, sha(sec.data()))
    return obj, sec


def edge(pair, offset, role):
    obj, sec = pair
    (name,) = [name for off, kind, name, add in refs(obj,sec.name)
               if (off,kind,add) == (offset,4,-4)]
    assert role in name and sec.data()[offset-1] == 0xe8
    print('source call', hex(offset-1), name)
    return name


def call(at, dest):
    raw = read(at,5)
    assert raw == b'\xe8'+struct.pack('<i',dest-at-5)
    print('target call', hex(at), raw.hex(), hex(dest))


def frame(va, size):
    (f, header), = ctx['index'][va]
    data = read(f,4+ctx['u32'](read(f,4),0))
    assert struct.unpack_from('<iI',data,8) == (va-f-8,size)
    print('target', hex(va), hex(header), read(header,8).hex(), hex(f), data.hex())
    return f, data


def compare(pair, va, size, bindings, lsda=None):
    obj, sec = pair
    f, target_frame = frame(va,size)
    assert sec.data_size == size
    raw = sec.data()
    out = bytearray(raw)
    for (off,kind,name,add),(field,t,role,dst) in zip(refs(obj,sec.name),bindings,strict=True):
        assert (off,kind,add) == (field,t,-4) and role in name
        struct.pack_into('<i',out,off,dst-va-off+add)
        print('field', hex(va+off), kind, name, add, hex(dst))
    target = read(va,size)
    print('raw', sum(x==y for x,y in zip(raw,target)), raw.hex())
    assert out == target
    print('placed', size, sha(out), out.hex())
    for i in range(size):
        corrupted = out.copy()
        corrupted[i] ^= 1
        assert corrupted != target
    print('rejected', size, 'individual byte flips')
    rows = list(refs(obj,'.eh_frame'))
    (pos,) = [i-8 for i,k,n,a in rows if (k,n,a)==(2,sec.name,0)]
    frames = obj.get_section_by_name('.eh_frame').data()
    source = frames[pos:pos+4+ctx['u32'](frames,pos)]
    linked = bytearray(source)
    cie = ctx['cleanup'] if lsda else ctx['eh']
    start = pos+4-ctx['u32'](frames,pos+4)
    c = frames[start:start+4+ctx['u32'](frames,start)]
    c = bytearray(c)
    assert [r for r in rows if start <= r[0] < start+len(c)] == (
        [(start+19,2,"DW.ref.rust_eh_personality",0)] if lsda else [])
    if lsda:
        assert list(refs(obj,".data.DW.ref.rust_eh_personality")) == [(0,1,"rust_eh_personality",0)]
        struct.pack_into("<i",c,19,ctx["slot"]-cie-19)
    assert c == read(cie,len(c))
    struct.pack_into('<Ii',linked,4,f+4-cie,va-f-8)
    expected = [(pos+8,2,sec.name,0)]
    if lsda:
        label = sec.name.replace('.text.','.gcc_except_table.')
        expected.append((pos+17,2,label,0))
        struct.pack_into('<i',linked,17,lsda-f-17)
        table = obj.get_section_by_name(label).data()
        assert len(table)==16 and table == read(lsda,16)
        print('LSDA',hex(lsda),table.hex())
    assert [r for r in rows if pos<=r[0]<pos+len(source)] == expected
    assert linked == target_frame
    print('source frame', source.hex(), 'CIE',hex(cie),c.hex())


row, = [r for r in ctx['doc']['records'] if int(r['start'],16)==0x28aa050]
root = next(o for o in objects if Path(o.stream.name).name==row['object'])
pair = root, root.get_section_by_name(row['section'])
names = [edge(pair,i,'from_iter') for i in (0xe7,0x254)]
assert names[0]==names[1]
collector = resolve(names[0])
vector = resolve(edge(collector,67,'SpecFromIter'))
iterator = resolve(edge(vector,93,'Iterator'))
assert [x[1].data_size for x in (collector,vector)] == [293,1038]
frame(0x22bdfa0,1177)
for site in (0x28aa136,0x28aa2a3):
    call(site,0x22bdfa0)
for site in (0x22be04d,0x22be243):
    call(site,0x238a120)
slots = {0x642fbc0:0x43a956,0x642e318:0x43a956,0x64df830:0x1680c10}
rows = [(r['r_offset'],r['r_info'],r['r_addend']) for r in
        elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in slots]
assert sorted(rows)==sorted((a,8,b) for a,b in slots.items())
print('RELATIVE', rows)
assert read(0x64df830,8)==bytes(8)
bindings = [(511,2,'anon.',0x642fbc0),(517,9,'unwrap_failed',0x64df830),
            (526,2,'anon.',0x642e318),(532,9,'unwrap_failed',0x64df830)]
for r,b,coord in zip(list(refs(iterator[0],iterator[1].name))[::2],bindings[::2],
                     [(534,47),(161,36)],strict=True):
    data,path = prior['location'](iterator[0],r[2])
    assert data == read(b[3],24) == struct.pack('<QQII',0,95,*coord)
    assert path == read(slots[b[3]],96) and path.endswith(b'/btree/navigate.rs\0')
    assert data != read(bindings[2 if b[0]==511 else 0][3],24)
    print('location',hex(b[3]),data.hex(),path)
compare(iterator,0x238a120,538,bindings,0x214d1c)
