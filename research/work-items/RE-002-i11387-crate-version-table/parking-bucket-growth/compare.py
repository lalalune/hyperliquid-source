"""RE-002 #11387. Static constructor-to-RawVec call graph."""
import hashlib
from pathlib import Path
import runpy
import sys

family = Path(__file__).resolve().parents[1]
c = runpy.run_path(str(family/'parking-table-allocator/compare.py'))
elf, u = c['elf'], c['u']
one, amort, finish = 0x5bb6920, 0x5bb69e0, 0x5bb6950
external = {'12handle_error': (0x64df498, 0x141e264),
            '_rjem_rallocx': (0x64df580, 0x635a790),
            '_rjem_mallocx': (0x64df590, 0x63577f0)}
elf.caller(0x5bb658c, one, 0x64ec190)
elf.caller(one+4, amort)
elf.caller(amort+0x36, finish)
for site, (key, (slot, dest)) in zip([one+32, finish+74, finish+107], external.items()):
    elf.caller(site, dest, slot)
    if key.startswith('_rjem'):
        row, = [r for r in c['native']['records'] if r['start'] == dest]
        assert row['builds'][0]['symbol'] == key
        assert hashlib.sha256(elf.frame(dest)[2]).hexdigest() == row['sha256']
        print(key, row['id'], row['sha256'])


def compare(folder):
    probe = u['Probe'](folder/'libprobe.so')
    names = {}
    for va, key in [(one, '8grow_one'), (amort, '14grow_amortized'), (finish, '11finish_grow')]:
        obj, sec = c['function'](folder, key)
        names[va] = (obj, sec)
    symbols = {va: sec.split('._ZN')[1] for va, (_, sec) in names.items()}
    linked = {va: probe.symbols['_ZN'+name] for va, name in symbols.items()}
    start, size = c['symbol'](probe, '9HashTable3new')
    parent = probe.read(start, size)
    off, = [i.address for i in elf.md.disasm(parent, 0) if i.bytes[:2] == b'\xff\x15'
            and probe.rel.get(u['ptr'](parent, start, i.address+2)) == linked[one][0]]
    print('constructor', folder.parent.name, folder.name, hex(start), hex(off), parent[off:off+6].hex())
    if folder.name == 'jem':
        assert off == 0x130
    edges = {one: [(5, amort), (34, '12handle_error')], amort: [(55, finish)],
             finish: [(76, '_rjem_rallocx'), (109, '_rjem_mallocx')]}
    for va, (obj, sec) in names.items():
        addr, size = linked[va]
        data = probe.read(addr, size)
        print(hex(addr), size, data.hex())
        if va == finish and folder.name == 'system':
            assert len(elf.section(obj, sec)) == size == 248 != len(elf.frame(va)[2])
            print('system extent mismatch', elf.section(obj, sec).hex())
            continue

        def resolve(kind, name):
            if kind == 'R_X86_64_PLT32':
                dest, = [v for v, (_, s) in names.items() if s == name]
                return dest
            assert kind == 'R_X86_64_GOTPCREL'
            slot, = [v[0] for k, v in external.items() if name.endswith(k)]
            return slot

        elf.check(obj, sec, va, len(edges[va]), resolve)
        assert size == len(elf.section(obj, sec))
        for field, key in edges[va]:
            ref = u['ptr'](data, addr, field)
            if isinstance(key, int):
                assert data[field-1] == 0xe8 and ref == linked[key][0]
                print('direct', hex(ref))
            else:
                dest, = [v[0] for k, v in probe.symbols.items() if k.endswith(key)]
                assert data[field-2:field] == b'\xff\x15' and probe.rel[ref] == dest
                print(key, hex(ref), hex(dest))


for n in ('10', '12'):
    for kind in ('jem', 'system'):
        compare(Path(sys.argv[1])/n/kind)
