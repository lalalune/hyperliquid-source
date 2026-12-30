"""MIT. RE-008 #3928 static signer diagnostic dispatch."""
import contextlib
import io
from pathlib import Path
import runpy

prior = Path(__file__).resolve().parent.parent / 'signer-iterator-panic'
with contextlib.redirect_stdout(io.StringIO()) as log:
    env = runpy.run_path(str(prior / 'check.py'))
assert log.getvalue() == (prior / 'offline.log').read_text(encoding="utf-8")
v, node, obj = (env[k] for k in ('v', 'node', 'std'))
print('RE-008 #3928 #115', v['old']['DIGEST'])
print('std', v['sha'](obj.stream.getvalue()))
slots = {
    0x64ec640: (0x5c9b316, 'panic_with_hook'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df6f0: (0x1680500, 'fmt5write'),
}
data = {}
counts = []

def function(symbol, addr, destinations):
    sec = env['section'](obj, symbol)
    code = sec.data()
    refs = v['relocs'](obj, sec.name)
    print(hex(addr), symbol, code.hex(), refs)
    fields = []
    for (p, kind, add, name), dest in zip(refs, destinations, strict=True):
        assert add == -4
        if kind == 9:
            impl, label = slots[dest]
            assert label in name
            env['slot'](dest, impl)
        elif kind == 2:
            assert name.startswith('.data.rel.ro.') and data.setdefault(dest, name) == name
        else:
            assert kind == 4 and code[p-1] == 0xe8
            assert (dest == 0x63f0a50 and name == '_Unwind_Resume') or (
                dest == 0x5c812d0 and 'panic_handler' in name)
        fields.append((p, dest))
    target = node.read(addr, len(code))
    linked = env['placed'](code, addr, fields)
    env['compare']('placed', addr, linked)
    for i, (p, dest) in enumerate(fields):
        wrong = fields.copy()
        wrong[i] = p, dest+1
        assert env['placed'](code, addr, wrong) != target
    counts.append((sum(x == y for x,y in zip(code,target)), len(code)))
    print('raw', counts[-1])
    v['ranges'][symbol] = (addr, len(code))
    return refs

env['slot'](0x64ec5d8, 0x5c78380)
(wrapper,) = function(env['name'], 0x5c78380, [0x5c812d0])
function(wrapper[3], 0x5c812d0, [0x64c31c0,0x64ec640,0x64c3188,0x64ec640,0x64df4a0,0x63f0a50])
plt = node.elf.get_section_by_name('.rela.plt')
jump, = [r for r in plt.iter_relocations() if r['r_offset'] == 0x64ee178]
assert jump['r_info_type'] == 7
assert node.elf.get_section(plt['sh_link']).get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'
env['compare']('Unwind_Resume PLT jump',0x63f0a50,b'\xff\x25'+(0x64ee178-0x63f0a56).to_bytes(4,'little'))
for table, size, entries in [
    (0x64c31c0,32,[
        (0x5c743a0,[0x64df4a0]), (0x5ca5f50,[0x64df6f0]),
        (0x5caa170,[0x64c30f8,0x64df6f0,0x64df480,0x64c4120,0x64df490,0x64df4a0,0x63f0a50]),
        (0x5caa0d0,[0x64c30f8,0x64df6f0,0x64c4120,0x64df4a0,0x63f0a50]),
        (0x5cad600,[])]),
    (0x64c3188,16,[
        (0x5ca75c0,[]), (0x5ca6200,[0x64df480,0x64c3e20,0x64df490]),
        (0x5ca61e0,[0x64c3e20]), (0x5ca61f0,[])])]:
    name = data[table]
    raw = obj.get_section_by_name(name).data()
    assert len(raw) == 56 and raw[8:24] == size.to_bytes(8,'little') + (8).to_bytes(8,'little')
    env['compare'](name, table, raw)
    offsets = ([0] if size == 32 else []) + [24,32,40,48]
    assert [i for i in range(56) if table+i in node.rela] == offsets
    for (p,k,b,s),offset,(dest,edges) in zip(v['relocs'](obj,name),offsets,entries,strict=True):
        assert (p,k,b) == (offset,1,0)
        env['slot'](table+p,dest)
        function(s,dest,edges)
print(data)
fdes = node.fdes()
for a,n in list(v['ranges'].values())[-11:]:
    print(fdes[a])
print('PASS',len(counts),'FDEs, raw equal',sum(a==b for a,b in counts),
      'raw bytes',sum(a for a,b in counts),'placed',sum(b for a,b in counts))
