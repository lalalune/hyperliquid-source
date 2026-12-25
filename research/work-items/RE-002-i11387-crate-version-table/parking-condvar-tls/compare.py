"""RE-002 i11387. Compare Condvar against the mutex TLS placement."""
import sys
from pathlib import Path
import runpy

scope = runpy.run_path(str(Path(__file__).resolve().parents[1]/'parking-mutex-tls/replay.py'))
elf = scope['elf']
compare = scope['compare']
g = compare.__globals__
g['locations'] = {(352, 45): 0x64bd308, (352, 5): 0x64bd320, (363, 23): 0x64bd338,
                  (390, 23): 0x64bd3c8}
g['got'].update({'RawMutex11unlock_slow': (0x64e0f38, 0x5bb5650),
                 'RawMutex9lock_slow': (0x64e01f8, 0x5bb59d0), 'panic_fmt': (0x64df6b8, 0x1680e80)})
prior = g['resolve']


def resolve(obj, kind, sym):
    if kind == 'PC32':
        data = elf.section(obj, sym)
        if sym.startswith('.rodata.'):
            addr = 0x93fcf0
            assert len(data) == 62 and elf.image.find(data) == addr and elf.image.count(data) == 1
            print('unique literal', hex(addr), data.hex())
            return addr
        if data[16:] == bytes.fromhex('5d0100000d000000'):
            addr = 0x64bd2f0
            actual = elf.image[addr-8192:addr-8192+24]
            assert actual[16:] == data[16:] and elf.image[0x434e81:0x434e81+64].endswith(b'/src/condvar.rs')
            row, = [r for r in elf.rel if r.startswith(f'{addr:016x} ') and 'RELATIVE' in r and r.endswith(' 434e81')]
            print('location', row, data.hex(), actual.hex())
            return addr
    return prior(obj, kind, sym)


g['resolve'] = resolve
root = Path(sys.argv[1])
elf.caller(0x5a34b5b, 0x5bb4670, 0x64e73b8)
elf.caller(0x5bb4c29, 0x5bb5650, 0x64e0f38)
elf.caller(0x5bb4c3e, 0x5bb59d0, 0x64e01f8)
compare(root, 'Condvar19wait_until_internal', 0x5bb4670, 1677, 0x3fb454, 34, 41, 1677)

# Equal extent is insufficient. Count differences outside even the union
# of both object relocation sets and the whole TLS relaxation.
needle = 'Condvar19wait_until_internal'
_, _, negative, nr = scope['locate'](root/'bin', needle)
_, parent, positive, pr = scope['locate'](root/'cdylib', needle)
excluded = set(range(41, 57))
for off, _, _ in nr + pr:
    excluded.update(range(off, off+4))
diff = [i for i in range(len(positive)) if i not in excluded and positive[i] != negative[i]]
assert diff
print('bin differing outside union', len(diff), 'of', len(positive)-len(excluded), diff)

probe = root/'cdylib/libprobe.so'
symbols = {w[3]: (int(w[0], 16), int(w[1], 16)) for line in elf.run('nm', '-S', probe).splitlines()
           if len(w := line.split()) == 4 and w[2] in ('t', 'T')}
base, = [int(w[3], 16) for line in elf.run('objdump', '-h', probe).splitlines()
         if len(w := line.split()) > 4 and w[1] == '.text']
slots = {int(w[0], 16): int(w[3], 16) for line in elf.run('readelf', '-Wr', probe).splitlines()
         if len(w := line.split()) == 4 and w[2] == 'R_X86_64_RELATIVE'}
start, length = symbols[parent]
assert length == 1677
for offset, child, extent in [(0x5bb, 'RawMutex11unlock_slow', 885), (0x5d0, 'RawMutex9lock_slow', 1693)]:
    name, = [s for k, _, s in pr if k == offset and child in s]
    site = start+offset-2
    ins = elf.section(probe, '.text')[site-base:site-base+6]
    assert ins[:2] == b'\xff\x15'
    slot = site+6+int.from_bytes(ins[2:], 'little', signed=True)
    assert symbols[name] == (slots[slot], extent)
    print('linked edge', hex(site), ins.hex(), hex(slot), hex(slots[slot]), name, extent)
