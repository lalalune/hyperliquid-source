"""MIT. RE-008 verify a joined weighted quorum from two pairs of rlibs."""
import runpy
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
p = Path(__file__).parent.parent
env = runpy.run_path(str(p/'quorum-drain-archive/check.py'))
ctx = env['ctx']
read, refs, w, sha = (ctx[k] for k in ('read', 'relocations', 'w', 'sha'))
frames = subprocess.check_output(['readelf', '-wf', ctx['node']])
dyn = subprocess.check_output(['readelf', '-rW', ctx['node']], text=True)
print('weighted join', ctx['digest'])
for path in [w/'weighted.rs', w/'base.rs']:
    print(path.name, sha(path.read_bytes()))
objects = []
for f in sorted((w/'a/weighted').glob('*')):
    if f.suffix in ('.rlib', '.o'):
        assert f.read_bytes() == (w/'b/weighted'/f.name).read_bytes()
    if f.suffix == '.o':
        objects.append(ELFFile(f.open('rb')))
        print(f.name, sha(f.read_bytes()))
assert len(objects) == 14


def definition(part, size=None):
    (obj, sym), = [(obj, s) for obj in objects
                   for s in obj.get_section_by_name('.symtab').iter_symbols()
                   if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF'
                   and part in s.name and (size is None or s['st_size'] == size)]
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    return obj, sym.name, sec


def relative(slot, dest):
    line, = [l for l in dyn.splitlines() if l.startswith(f'{slot:016x} ')]
    assert line.split()[2:] == ['R_X86_64_RELATIVE', f'{dest:x}']
    print(line)


q, s, c = 0x28aa050, 0x4d3e1a0, 0x2738a80
relative(0x64e6a98, s)
for loc, line in [(0x649cd70, 30), (0x649cd58, 26)]:
    relative(loc, 0x44ae86)
    assert read(loc, 24) == struct.pack('<QQII', 0, 38, line, 15)
    assert read(0x44ae86, 38) == b'node/src/consensus/validator_stakes.rs'
    print(hex(loc), read(loc,24).hex(), read(0x44ae86,38))

rows = {int(r['start'],16):r for r in ctx['doc']['records']}
bindings = {}
for va, name, size in [(q,'6quorum17h',798), (s,'9ext_weigh17h',365), (c,'16share_has_quorum17h',511)]:
    obj, symbol, sec = definition(name, size)
    if va != q:
        assert bindings[va] == symbol
    pin = f'pc={va:016x}..{va+size:016x}'
    assert frames.count(pin.encode()) == 1
    raw = sec.data()
    target = read(va, size)
    print(pin, symbol, 'raw', raw.hex())
    if va == s:
        edges = [(110,2,'.data.rel.ro',0x649cd70), (120,4,'sat_sum',0x4e44c00),
                 (310,2,'.data.rel.ro',0x649cd58), (320,4,'sat_sum',0x4e406f0)]
    else:
        edges = [(r['offset'], {'PC32':2,'PLT32':4,'GOTPCREL':9}[r['type']],
                  r['symbol'].split('17h')[0].split('..Lanon')[0], int(r['dest'],16))
                 for r in rows[va]['relocations']]
    out = bytearray(raw)
    for entry, (offset, kind, tag, dst) in zip(refs(obj,sec.name),edges,strict=True):
        off, typ, label, add = entry
        assert (off,typ,add) == (offset,kind,-4) and tag in label, (entry,tag)
        print(entry, '=>',hex(dst))
        if va == q and off in (243,610):
            bindings[s if off == 243 else c] = label
        if va == s and typ == 4:
            _, fn, body = definition(label)
            assert fn == label
            print('local fold', body.data_size, sha(body.data()))
        if va == s and typ == 2:
            print('local location', obj.get_section_by_name(label).data().hex())
        struct.pack_into('<i',out,off,dst+add-va-off)
    assert out == target
    for i in range(size):
        bad = out.copy()
        bad[i] ^= 1
        assert bad != target
    print('raw equal',sum(a==b for a,b in zip(raw,target)), 'placed and flips',size,sha(out),out.hex())
    if va == s:
        for a,b in [(110,310),(120,320)]:
            bad = out.copy()
            for x,y in [(a,b),(b,a)]:
                struct.pack_into('<i',bad,x,struct.unpack_from('<i',out,y)[0]+y-x)
            assert bad != target
        print('rejected swapped locations and swapped folds')
