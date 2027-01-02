"""Follow Additional -> BTreeMap::drop -> dying_next in the live deque probe."""
import runpy
import struct
from pathlib import Path

# Reuse the two-build comparison, FDE reader and probe identity checks.
base = runpy.run_path(str(Path(__file__).parent.parent / 'deque-drop/replay.py'))
symbols = base['symbols']
image, ends, decoder = (base[k] for k in ('image', 'ends', 'decoder'))
ELFFile = base['ELFFile']
pos, kind, add, drop = base['edges'][0]
assert (pos, kind, add) == (26, 4, -4) and 'BTreeMap' in drop
outer, edges = symbols[drop]
print('map drop', drop, outer.hex(), edges)
name = edges[0][3]
assert 'dying_next' in name
assert [e for e in edges if e[3] == name] == [(p, 4, -4, name) for p in (102, 151)]
assert all(outer[p-1] == 232 for p in (102, 151))
raw, refs = symbols[name]
va = 0x244b6e0
assert ends[va] == va + len(raw) == 0x244ba8a
body = image.get(va, len(raw))
for start in (0x242dfc0, 0x242e150):
    assert ends[start] == start + 388
    for off in (169, 230):
        site = start + off
        call = image.get(site, 5)
        assert call == b'\xe8' + struct.pack('<i', va-site-5)
        print('edge', hex(site), call.hex(), hex(va))

def locations(root):
    result = {}
    for obj in sorted(root.glob('main.main*.o')):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            tab = elf.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym.name not in (refs[4][3], refs[6][3]) or sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                sec = elf.get_section(sym['st_shndx'])
                r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0)
                s = tab.get_symbol(r['r_info_sym'])
                assert s['st_value'] == 0
                result[sym.name] = sec.data(), elf.get_section(s['st_shndx']).data()
    return result

locs = locations(base['a'])
assert locs == locations(base['b'])
alloc, fail = 0x64df4a0, 0x64df830
first, second = 0x642fba8, 0x642fc20
bindings = {alloc: 0x635de30, fail: 0x1680c10, first: 0x43a956, second: 0x43a956}
with base['path'].open('rb') as f:
    dyn = ELFFile(f).get_section_by_name('.rela.dyn')
    got = [(r['r_offset'], r['r_info_type'], r['r_addend'])
           for r in dyn.iter_relocations() if r['r_offset'] in bindings]
    print('dynamic', got)
    assert sorted(got) == sorted((k, 8, v) for k, v in bindings.items())

def check_location(data, path, dest):
    return (data == image.get(dest, 24) and len(path) == 96 and
            path[:95] == image.get(bindings[dest], 95))

placed = bytearray(raw)
assert [r[0] for r in refs] == [394,454,856,904,911,917,926,932]
for (p, t, a, symbol), dest in zip(refs, [alloc]*4+[first,fail,second,fail], strict=True):
    assert a == -4 and raw[p:p+4] == bytes(4)
    if dest in (first, second):
        assert t == 2
        data, path = locs[symbol]
        print(hex(dest), data.hex(), path)
        assert check_location(data, path, dest)
        assert not check_location(data, path, first+second-dest)
        for i in range(119):
            variant = bytearray(data+path)
            variant[i] ^= 1
            assert not check_location(variant[:24], variant[24:], dest)
    else:
        assert t == 9 and (symbol == 'sdallocx' if dest == alloc else symbol.endswith('unwrap_failed'))
    struct.pack_into('<i', placed, p, dest+a-va-p)

def operands(buf):
    result = []
    decoder.detail = True
    for i in decoder.disasm(bytes(buf), va):
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        if 'rip' in i.op_str:
            result.append((i.address-va+i.disp_offset, i.address+i.size+i.disp))
    assert i.address+i.size == ends[va]
    return result

print('object', name, raw.hex(), refs)
src = operands(placed)
print('target', hex(va), hex(ends[va]), base['sha'](body), body.hex())
dst = operands(body)
print('operands', src, dst)
assert [p for p,_ in src] == [r[0] for r in refs]
assert [p for p,_ in dst] == [229,298,499,904,911,917,926,932]
assert [x for _,x in src] == [x for _,x in dst]
for p, expected in dst:
    altered = bytearray(body)
    altered[p] ^= 1
    assert struct.unpack_from('<i', altered, p)[0]+va+p+4 != expected
diff = [i for i in range(len(raw)) if placed[i] != body[i]]
print('placed differences', diff)
print('raw equal', sum(x==y for x,y in zip(raw,body)), 'placed equal', len(raw)-len(diff),
      'extent', len(raw), 'equal suffix', len(raw)-1-max(diff))
print('controls: 238 location/path flips, 2 swaps, 8 changed operands rejected')
