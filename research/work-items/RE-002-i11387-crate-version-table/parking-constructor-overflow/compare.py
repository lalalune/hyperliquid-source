"""RE-002 #11387. Three checked arithmetic branches in HashTable::new."""
from pathlib import Path
import runpy
import struct
import sys
import tomllib

u = runpy.run_path(str(Path(__file__).resolve().parents[1]/'parking-unlock-clock/replay.py'))
elf, ptr = u['elf'], u['ptr']
slots = u['relative'](elf.rel)
_, va, target = elf.frame(0x5bb6460)
assert va == 0x5bb6460 and len(target) == 590
# Branch, location load, target record, line, column, arithmetic.
sites = [(0x19, 0x1e2, 0x64bd5c8, 71, 24, 'mul'),
         (0x44, 0x1ef, 0x64bd5e0, 1400, 5, 'add'),
         (0x11d, 0x1d3, 0x64bd5f8, 78, 43, 'add')]
helpers = {'add': (0x64df520, 0x1681da0, 0x46eadd, 28),
           'mul': (0x64df870, 0x1681dc0, 0x46eaf9, 33)}


def edge(data, start, branch, load):
    assert data[branch:branch+2] == (b'\x0f\x80' if branch == 0x19 else b'\x0f\x84')
    assert ptr(data, start, branch+2) == start+load
    assert data[load:load+3] == b'\x48\x8d\x3d' and data[load+7:load+9] == b'\xff\x15'
    loc, slot = (ptr(data, start, load+i) for i in (3, 9))
    print(hex(start+branch), data[branch:branch+6].hex(), hex(start+load),
          data[load:load+13].hex(), hex(loc), hex(slot))
    return loc, slot


def symbol(probe, key):
    name, = [n for n in probe.symbols if key in n]
    return name, *probe.symbols[name]


def check(root, mapped):
    versions = {p['name']: p['version'] for p in
                tomllib.loads((root/'workspace/Cargo.lock').read_text(encoding="utf-8"))['package']}
    assert versions['parking_lot_core'] == '0.9.'+root.name
    print(versions, 'mapped', mapped)
    folder = root/'jem'
    probe = u['Probe'](folder/'libprobe.so')
    _, addr, size = symbol(probe, '9HashTable3new')
    assert size == len(target)
    code = probe.read(addr, size)
    for index, (branch, load, loc, line, col, op) in enumerate(sites):
        slot, dest = helpers[op][:2]
        assert edge(target, va, branch, load) == (loc, slot)
        elf.caller(va+load+7, dest, slot)
        place, ref = edge(code, addr, branch, load)
        assert probe.rel[ref] == symbol(probe, 'panic_const_'+op+'_overflow')[1]
        actual = elf.image[loc-8192:loc-8192+24]
        record = probe.read(place, 24)
        assert actual[16:] == record[16:] == struct.pack('<II', line, col)
        length = int.from_bytes(actual[8:16], 'little')
        path = elf.image[slots[loc]:slots[loc]+length]
        source = probe.read(probe.rel[place], int.from_bytes(record[8:16], 'little'))
        same = mapped or line == 1400
        print('record', actual.hex(), record.hex(), hex(slots[loc]), hex(probe.rel[place]), same)
        assert (source == path) == same
        if same:
            assert record == actual and probe.read(probe.rel[place]+1, length) != path
            print('path', path.hex())
        else:
            assert source.endswith(b'/core/src/parking_lot.rs')
        wrong = sites[(index+1) % len(sites)][2]
        assert record[16:] != elf.image[wrong-8192+16:wrong-8192+24]
    if not mapped:
        return
    obj, = folder.glob('probe.core-*.o')
    for op, (_, dest, msg, length) in helpers.items():
        name, start, size = symbol(probe, 'panic_const_'+op+'_overflow')
        sec, = [s for s in elf.parts(obj) if s.endswith('.'+name) and s.startswith('.text.')]
        literal = elf.image[msg:msg+length]
        data = probe.read(start, size)
        assert size == 25 and int.from_bytes(data[15:19], 'little') == 2*length+1
        assert probe.read(ptr(data, start, 10), length) == literal
        assert probe.read(ptr(data, start, 10)+1, length) != literal
        fmt = symbol(probe, '9panic_fmt')
        assert probe.rel[ptr(data, start, 21)] == fmt[1]
        elf.caller(dest+19, 0x1680e80, 0x64df6b8)
        print('linked', hex(start), data.hex(), literal.hex(), hex(fmt[1]))

        def resolve(kind, key):
            if kind == 'R_X86_64_PC32':
                assert elf.section(obj, key) == literal
                return msg
            assert kind == 'R_X86_64_GOTPCREL' and key == fmt[0]
            return 0x64df6b8

        elf.check(obj, sec, dest, 2, resolve)


for release in ('10', '12'):
    check(Path(sys.argv[1])/release, False)
    check(Path(sys.argv[2])/release, True)
