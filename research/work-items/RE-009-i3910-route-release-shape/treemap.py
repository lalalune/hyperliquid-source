import glob, sys, struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
sys.path.insert(0, 'tools')
from elf_index import sections
deps = sys.argv[1]
data = open('artifacts/node/115/hl-node', 'rb').read()
text = next(s for s in sections(data) if s['name'] == '.text')
def tgt(va, n):
    o = text['offset'] + va - text['address']
    return data[o:o + n]
funcs = dict()
for path in sorted(glob.glob(deps + '/rt-*.rcgu.o')):
    fh = open(path, 'rb')
    if fh.read(4) != b'ELF':
        continue
    fh.seek(0)
    elf = ELFFile(fh)
    symtab = elf.get_section_by_name('.symtab')
    relmap = dict()
    for rs in elf.iter_sections():
        if isinstance(rs, RelocationSection):
            relmap.setdefault(rs['sh_info'], []).extend((r['r_offset'], symtab.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations())
    for s in symtab.iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] and isinstance(s['st_shndx'], int):
            sec = elf.get_section(s['st_shndx'])
            body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
            rels = [(o - s['st_value'], n) for o, n in relmap.get(s['st_shndx'], []) if s['st_value'] <= o < s['st_value'] + s['st_size']]
            funcs[s.name] = (body, rels, path.split('/')[-1][:30])
routes = [n for n in funcs if 'drop_in_place' in n and 'Route' in n]
for r in sorted(routes):
    body, rels, obj = funcs[r]
    tree = [n for o, n in rels if 'BTreeMap' in n]
    print(r[:80], len(body), obj)
    for t in sorted(set(tree)):
        tb, trels, _ = funcs.get(t, (b'', [], ''))
        masked = set()
        for o, _n in trels:
            masked.update(range(o, o + 4))
        for va in (0x5246b60, 0x524a160):
            g = tgt(va, 849)
            eq = len(tb) == 849 and all(tb[i] == g[i] for i in range(849) if i not in masked)
            dif=[i for i in range(min(849,len(tb))) if i not in masked and tb[i]!=g[i]]
            print('   tree', t[-22:], hex(va), len(dif), dif[:12], [(tb[i],g[i]) for i in dif[:6]])
