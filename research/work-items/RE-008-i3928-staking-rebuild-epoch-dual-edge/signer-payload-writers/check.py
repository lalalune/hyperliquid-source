"""MIT. RE-008 #3928. Follow signer payload Write and Any dispatch."""
import contextlib
import io
from pathlib import Path
import runpy

prior = Path(__file__).resolve().parent.parent / 'signer-payload-dispatch'
with contextlib.redirect_stdout(io.StringIO()) as log:
    prev = runpy.run_path(str(prior / 'check.py'))
assert log.getvalue() == (prior / 'offline.log').read_text(encoding="utf-8")
env, obj, node, v = (prev[k] for k in ('env','obj','node','v'))
print('RE-008 #3928 #115', v['old']['DIGEST'], 'std', v['sha'](obj.stream.getvalue()))
dyn = node.elf.get_section_by_name('.rela.dyn')
copy, = [r for r in dyn.iter_relocations() if r['r_offset'] == 0x64df508]
assert copy['r_info_type'] == 6
assert node.elf.get_section(dyn['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy'
print('GLOB_DAT 0x64df508 memcpy')
methods = {}
for addr, size, cells in [
    (0x64c30f8,24,{0:0x5c74660,24:0x5ca92d0,32:0x5ca91b0,40:0x5cad2b0}),
    (0x64c4120,24,{0:0x5c74660,24:0x5ca55e0}),
    (0x64c3e20,16,{24:0x5ca55f0})]:
    name = prev['data'][addr]
    raw = obj.get_section_by_name(name).data()
    print(name)
    assert len(raw) == max(cells)+8
    assert raw[8:24] == size.to_bytes(8,'little') + (8).to_bytes(8,'little')
    env['compare']('table',addr,raw)
    assert [i for i in range(len(raw)) if addr+i in node.rela] == list(cells)
    for (p,k,b,s),(offset,target) in zip(v['relocs'](obj,name),cells.items(),strict=True):
        assert (p,k,b) == (offset,1,0)
        env['slot'](addr+p,target)
        assert methods.setdefault(target,s) == s

reserve = set()
ids = []
counts = []
for addr, plan in [
    (0x5c74660, [(9,0x64df4a0,'_rjem_sdallocx')]),
    (0x5ca92d0, [(9,0x64df508,'memcpy'),(4,0x5c7f850,'do_reserve_and_handle')]),
    (0x5ca91b0, [(4,0x5c7f850,'do_reserve_and_handle')]),
    (0x5cad2b0, [(2,0x64c30f8,prev['data'][0x64c30f8]),(9,0x64df6f0,'fmt5write')]),
    (0x5ca55e0, [(2,0x454c30,'.Lanon.')]),
    (0x5ca55f0, [(2,0x4503e0,'.Lanon.')]),
    (0x5c7f850, [(4,0x5c8b9f0,'finish_grow'),(9,0x64df498,'handle_error'),
                 (9,0x64df498,'handle_error')])]:
    if addr == 0x5c7f850:
        (name,) = reserve
        sec = obj.get_section_by_name('.text.'+name)
        assert sec['sh_size'] == 130
    else:
        name = methods[addr]
        sec = env['section'](obj,name)
    code = sec.data()
    refs = v['relocs'](obj,sec.name)
    print(name,hex(addr),code.hex(),refs)
    fields = []
    for (p,k,b,s),(kind,dest,label) in zip(refs,plan,strict=True):
        assert (k,b) == (kind,-4) and label in s
        fields.append((p,dest))
        if k == 4:
            assert code[p-1] == 0xe8
            if dest == 0x5c7f850:
                reserve.add(s)
        if k == 9 and dest != 0x64df508:
            env['slot'](dest,{0x64df498:0x141e264,0x64df4a0:0x635de30,0x64df6f0:0x1680500}[dest])
        if label == '.Lanon.':
            sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(s)
            pool = obj.get_section(sym['st_shndx'])
            off = sym['st_value']
            assert pool.name == '.rodata.cst16' and sym['st_size'] == 16
            val = pool.data()[off:off+16]
            assert len(val) == 16
            env['compare'](pool.name+'+'+str(off),dest,val)
            ids.append(val)
    placed = env['placed'](code,addr,fields)
    env['compare']('placed',addr,placed)
    for i,(p,dest) in enumerate(fields):
        wrong = fields.copy()
        wrong[i] = p,dest-1
        assert env['placed'](code,addr,wrong) != node.read(addr,len(code))
    counts.append((sum(x==y for x,y in zip(code,placed)),len(code)))
    v['ranges'][name] = (addr,len(code))
    print('raw',counts[-1])
assert ids[0] != node.read(0x4503e0,16) and ids[1] != node.read(0x454c30,16)
fdes = node.fdes()
for a,n in list(v['ranges'].values())[-7:]:
    print(fdes[a])
print('PASS',len(counts),'FDEs raw',sum(a for a,b in counts),'placed',sum(b for a,b in counts))
