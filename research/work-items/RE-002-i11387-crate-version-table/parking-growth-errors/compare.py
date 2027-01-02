"""RE-002 #11387. Follow both RawVec failure arms in the growth probes."""
from pathlib import Path
import runpy
import sys

family = Path(__file__).resolve().parents[1]
g = runpy.run_path(str(family/'parking-bucket-growth/compare.py'))
elf, u = g['elf'], g['u']
# Input GOT, function VA, crate, outgoing GOT displacement fields and symbols.
graph = {
    '12handle_error': (0x64df498, 0x141e264, 'alloc',
                       {11: '17capacity_overflow', 17: '18handle_alloc_error'}),
    '17capacity_overflow': (0x64df6b0, 0x141e280, 'alloc', {25: '9panic_fmt'}),
    '9panic_fmt': (0x64df6b8, 0x1680e80, 'core', {40: '17rust_begin_unwind'}),
    '18handle_alloc_error': (0x64df490, 0x141e251, 'alloc', {15: '__rust_alloc_error_handler'}),
    '__rust_alloc_error_handler': (0x64df6a8, 0x5c827a0, 'std', {15: '8rust_oom'}),
    '8rust_oom': (0x64ec700, 0x5c9af00, 'std', {22: '8rust_oom0zEB6_'}),
    '17rust_begin_unwind': (0x64e1f30, 0x5c826c0, None, {}),
    '8rust_oom0zEB6_': (0x64ec5d0, 0x5c78370, None, {}),
}
for slot, va, _, edges in graph.values():
    for field, child in edges.items():
        got, dest = graph[child][:2]
        elf.caller(va+field-2, dest, got)

msg, loc, path = 0x456d73, 0x63f3cf0, 0x44a7ae
assert g['c']['slots'][loc] == path
text = elf.image[msg:msg+17]
record = elf.image[loc-8192:loc-8192+24]
source = elf.image[path:path+80]
print('target data', text.hex(), record.hex(), hex(path), source.hex())
assert text == b'capacity overflow'
assert source == b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/raw_vec/mod.rs'
assert record == bytes(8)+bytes.fromhex('50000000000000001c00000005000000')


def check(folder):
    probe = u['Probe'](folder/'libprobe.so')
    print('failure arms', folder.parent.name, folder.name)
    symbols = {}
    for key in graph:
        symbols[key], = [name for name in probe.symbols if name.endswith(key)]

    def resolve(kind, name):
        if kind == 'R_X86_64_GOTPCREL':
            key, = [k for k in edges.values() if symbols[k] == name]
            return graph[key][0]
        assert kind == 'R_X86_64_PC32' and va == 0x141e280
        if name.startswith('.rodata.'):
            assert elf.section(obj, name) == text
            return msg
        assert name.startswith('.data.rel.ro.') and elf.section(obj, name) == record
        block = elf.run('objdump', '-r', obj).split('RELOCATION RECORDS FOR ['+name+']:')[1]
        line, = block.split('\n\n')[0].splitlines()[2:]
        print(line)
        assert line.split() == ['0'*16, 'R_X86_64_64', '.rodata.str1.1']
        assert elf.section(obj, '.rodata.str1.1')[:80] == source
        return loc

    for key, (_, va, crate, edges) in graph.items():
        if not crate:
            continue
        obj, = sorted(folder.glob('probe.'+crate+'-*.o'))
        sec, = [s for s in elf.parts(obj) if s.startswith('.text.') and s.endswith(symbols[key])]
        elf.check(obj, sec, va, len(edges)+(2 if va == 0x141e280 else 0), resolve)
        addr, length = probe.symbols[symbols[key]]
        code = probe.read(addr, length)
        print('probe', hex(addr), code.hex())
        assert length == len(elf.section(obj, sec))
        for field, child in edges.items():
            slot = u['ptr'](code, addr, field)
            assert code[field-2:field] == b'\xff\x15'
            assert probe.rel[slot] == probe.symbols[symbols[child]][0]
            print('edge', hex(slot), hex(probe.rel[slot]), child)
        if va == 0x141e280:
            literal, location = [u['ptr'](code, addr, n) for n in (7, 14)]
            print('probe data', hex(literal), hex(location), hex(probe.rel[location]))
            for at, expected in [(literal, text), (location, record), (probe.rel[location], source)]:
                data = probe.read(at, len(expected))
                assert data == expected
                assert probe.read(at+1, len(expected)) != expected
                print('data', data.hex(), 'shift rejected')


for n in ('10', '12'):
    for kind in ('jem', 'system'):
        check(Path(sys.argv[1])/n/kind)
