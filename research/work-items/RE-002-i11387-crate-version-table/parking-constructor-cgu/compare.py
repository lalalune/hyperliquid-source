"""RE-002 #11387. Cargo partitioning versus HashTable::new."""
from pathlib import Path
import hashlib
import tomllib
import runpy
import struct
import sys

family = Path(__file__).resolve().parents[1]
u = runpy.run_path(str(family/'parking-unlock-clock/replay.py'))
elf, va = u['elf'], 0x5bb6460
elf.caller(0x5bb640b, va)
elf.caller(0x5bb6223, va)
elf.caller(va+0x52, 0x5c842e0)
elf.caller(va+0x249, 0x63f0a50)
got = {
    '12handle_error': (0x64df498, 0x141e264),
    '_rjem_mallocx': (0x64df590, 0x63577f0),
    '8grow_one': (0x64ec190, 0x5bb6920),
    '_rjem_rallocx': (0x64df580, 0x635a790),
    '_rjem_malloc': (0x64df480, 0x6355830),
    '18handle_alloc_error': (0x64df490, 0x141e251),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'panic_const_mul_overflow': (0x64df870, 0x1681dc0),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
}
locations = {(78, 43): 0x64bd5f8, (71, 24): 0x64bd5c8, (1400, 5): 0x64bd5e0}


def compare(folder):
    lock = (folder.parent/'workspace/Cargo.lock').read_bytes()
    versions = {p['name']: p['version'] for p in tomllib.loads(lock.decode())['package']}
    assert versions['parking_lot_core'] == '0.9.'+folder.parent.name
    print(hashlib.sha256(lock).hexdigest(), versions)
    obj, = sorted(folder.glob('probe.parking_lot_core-*.o'))
    sec, = [s for s in elf.parts(obj) if s.startswith('.text.') and '9HashTable3new' in s]
    probe = u['Probe'](folder/'libprobe.so')
    addr, length = probe.symbols[sec.removeprefix('.text.')]
    (parent, size), = [v for k, v in probe.symbols.items() if '16create_hashtable' in k]
    caller = probe.read(parent, size)
    assert caller[11] == 0xe8 and u['ptr'](caller, parent, 12) == addr
    print('constructor edge', hex(parent+11), caller[11:16].hex(), hex(addr))
    code = probe.read(addr, length)
    print('CGU1', folder.parent.name, folder.name, hex(addr), length, code.hex())
    assert len(elf.section(obj, sec)) == length
    if folder.name == 'system':
        assert length == 645
        return
    assert length == 590
    assert len(list(folder.glob('probe.parking_lot_core-*.o'))) == 1
    calls = iter([0x83, 0xa6, 0x12e, 0x15b, 0x175, 0x185, 0x1cd, 0x1dc,
                  0x1eb, 0x1f8, 0x206, 0x242])

    def resolve(kind, name):
        if kind == 'R_X86_64_PLT32':
            if name == '_Unwind_Resume':
                return elf.resolve(kind, name)
            assert '8Timespec3now' in name and u['ptr'](code, addr, 0x53) == probe.symbols[name][0]
            return 0x5c842e0
        if kind == 'R_X86_64_PC32':
            record = elf.section(obj, name)
            loc = locations[struct.unpack('<II', record[16:])]
            assert elf.image[loc-8192+16:loc-8192+24] == record[16:]
            return loc
        assert kind == 'R_X86_64_GOTPCREL'
        slot, dest = got[next(k for k in got if name == k or
                              (not k.startswith('_') and k in name))]
        field = next(calls)
        elf.caller(va+field-2, dest, slot)
        ref = u['ptr'](code, addr, field)
        assert code[field-2:field] == b'\xff\x15' and probe.rel[ref] == probe.symbols[name][0]
        print('probe GOT', hex(ref), hex(probe.rel[ref]))
        return slot

    table = elf.check(obj, sec, va, 17, resolve, 0x3fb4e4)
    assert len(table) == 40 and not list(calls)
    assert code[0x132:0x137] == bytes.fromhex('488b442408')


for release in ('10', '12'):
    for kind in ('jem', 'system'):
        compare(Path(sys.argv[1])/release/kind)
