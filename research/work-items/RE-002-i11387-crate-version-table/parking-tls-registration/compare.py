"""Compare both TLS callers, initialization, registration operand and destructor."""
from pathlib import Path
import runpy
import struct
import sys
import tomllib

u = runpy.run_path(str(Path(__file__).resolve().parents[1]/'parking-unlock-clock/replay.py'))
elf, ptr, locate = u['elf'], u['ptr'], u['mutex']['locate']
slots = u['relative'](elf.rel)
init, destroy = 0x5bb5130, 0x5bb5200
for site, dst, slot in [(0x5bb5187, 0x5bb6070, 0x64ec170), (0x5bb51d6, 0x5ca0d20, 0x64e0510),
                        (0x5bb51f8, 0x1680e60, 0x64df730)]:
    elf.caller(site, dst, slot)
assert slots[0x64ec168] == 0x64fff20 and slots[0x64ec148] == 0x64fff28
assert slots[0x64bd420] == 0x43edd6
print('target slots', [(hex(k), hex(slots[k])) for k in (0x64ec168, 0x64ec148, 0x64bd420)])


def compare(d):
    versions = {p['name']: p['version'] for p in tomllib.loads((d/'workspace/Cargo.lock').read_text(encoding="utf-8"))['package']}
    assert versions['parking_lot'] == '0.12.3' and versions['parking_lot_core'] == '0.9.'+d.name
    print(versions)
    folder = d/'jem'
    probe = u['Probe'](folder/'libprobe.so')
    obj, name, raw, rel = locate(folder, '16get_or_init_slow')
    start, size = probe.symbols[name]
    assert size == len(raw) == 206
    for caller, va, off in [('Condvar19wait_until_internal', 0x5bb4670, 0x578),
                            ('RawMutex9lock_slow', 0x5bb59d0, 0x309)]:
        _, parent, _, refs = locate(folder, caller)
        assert (off, 'PLT32', name) in refs
        addr, n = probe.symbols[parent]
        body = probe.read(addr, n)
        assert body[off-1] == 0xe8 and ptr(body, addr, off) == start
        print(caller, hex(addr+off-1), body[off-1:off+4].hex(), hex(start))
        elf.caller(va+off-1, init)

    child, = [sym for off, kind, sym in rel if off == 0x9f and kind == 'PC32' and 'lazy7destroy' in sym]
    counter, = [sym for off, _, sym in rel if off == 0x87 and '11NUM_THREADS' in sym]
    assert probe.symbols[child][1] == 24 and probe.symbols[counter][1] == 8
    mappings = [(0x59, 'ThreadData3new', 0x64ec170), (0x87, counter, 0x64ec168),
                (0x9f, child, destroy), (0xa8, 'linux_like8register', 0x64e0510),
                (0xb8, 'anon.', 0x93fd39), (0xbf, 'anon.', 0x64bd420),
                (0xca, 'panicking5panic', 0x64df730)]
    for symbol, target, fields in [(name, init, mappings), (child, destroy, [(15, counter, 0x64ec168)])]:
        ((file, sec),) = [(o, s) for o in folder.glob('probe.parking_lot-*.o')
                     for s in elf.parts(o) if s.startswith('.text.') and s.endswith(symbol)]
        base, length = probe.symbols[symbol]
        linked = probe.read(base, length)
        refs = iter(fields)

        def resolve(kind, sym):
            off, needle, dest = next(refs)
            assert needle in sym
            assert ptr(elf.frame(target)[2], target, off) == dest
            address, extent = probe.symbols[sym]
            ref = ptr(linked, base, off)
            print('linked', hex(base+off), linked[off:off+4].hex(), hex(ref), hex(address), extent)
            if kind == 'R_X86_64_GOTPCREL':
                assert probe.rel[ref] == address and dest in slots
                if sym == counter:
                    assert ptr(elf.frame(target)[2], target, off) != 0x64ec148
                return dest
            assert kind == 'R_X86_64_PC32' and ref == address
            if sym == child:
                assert linked[off-3:off] == bytes.fromhex('488d35')
                return dest
            assert extent == (40 if off == 0xb8 else 24)
            data = probe.read(address, extent)
            pos = dest if extent == 40 else dest-8192
            assert elf.image[pos:pos+extent] == data != elf.image[pos+1:pos+1+extent]
            print('data', hex(dest), data.hex())
            if extent == 24:
                assert struct.unpack('<QQII', data) == (0, 95, 98, 36)
                path = probe.read(probe.rel[address], 95)
                assert path == elf.image[slots[dest]:slots[dest]+95] and path.endswith(b'/native/lazy.rs')
                assert path != elf.image[slots[dest]+1:slots[dest]+96]
                print('path', hex(probe.rel[address]), path.decode())
            return dest

        elf.check(file, sec, target, len(fields), resolve)
        assert not list(refs)


for release in ('10', '12'):
    compare(Path(sys.argv[1])/release)
