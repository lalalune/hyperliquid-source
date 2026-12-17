"""Offline comparison of complete release_entries against Linux node 115."""
import subprocess as sp
import struct
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'timeout-size'))
from trace import inspect, ops, v

base = 0x5a8b3e0
inspect(base, [])
inspect(0x5a8e7c0, [])
assert v.fde(base) == (base, base + 155)
target = v.read(base, 155)
slots = {'release_bytes': (0x64e4cb8, 0x5a8e7c0),
         'free_storage': (0x64df4a0, 0x635de30)}
caller = 0x5b2b592
assert v.fde(caller) == (0x5b2b500, 0x5b2b5df)
edge = v.read(caller, 6)
print(hex(caller), edge.hex())
assert edge[:2] == b'\xff\x15' and caller+6+struct.unpack('<i', edge[2:])[0] == 0x64e4fa0
_, off, size = v.sections['.rela.dyn']
required = dict(slots.values()) | {0x64e4fa0: base}
found = {}
for addr, kind, dest in struct.iter_unpack('<QQq', v.b[off:off+size]):
    if addr in required:
        print(hex(addr), kind, hex(dest))
        assert kind == 8 and addr not in found
        found[addr] = dest
assert found == required
assert ops[base+0x45].op_str == 'r12'
for pc in (0x5a8e7d3, 0x5a8e7f1):
    assert pc + ops[pc].size + ops[pc].disp == slots['free_storage'][0]

def build(n):
    obj = Path('work') / f'i3926-release{n}.o'
    sp.run(['rustc', '--edition', '2021', '-O', '--crate-type', 'lib',
            '--emit', 'obj', here/'attachment.rs', '-o', obj], check=True)
    info = sp.check_output(['readelf', '-sWr', obj], text=True)
    print("\n".join(line.rstrip() for line in info.splitlines()))
    sym, = [l.split() for l in info.splitlines() if l.endswith(' release_entries')]
    assert int(sym[1], 16) == 0 and sym[2:4] == ['155', 'FUNC']
    raw = obj.with_suffix('.bin')
    sp.run(['objcopy', '-O', 'binary', '-j', '.text.release_entries', obj, raw], check=True)
    code = raw.read_bytes()
    assert len(code) == len(target)
    relocs = info.split("'.rela.text.release_entries'")[1].split('\n\n')[0]
    rows = [l.split() for l in relocs.splitlines()[2:]]
    assert len(rows) == 3
    linked = bytearray(code)
    for fields, (offset, name) in zip(rows, [(31, 'release_bytes'), (99, 'free_storage'),
                                             (139, 'free_storage')]):
        assert int(fields[0], 16) == offset and fields[2] == 'R_X86_64_GOTPCREL'
        assert fields[4:] == [name, '-', '4']
        struct.pack_into('<i', linked, offset, slots[name][0] - 4 - (base+offset))
    return code, linked

raw, linked = build(1)
assert build(2) == (raw, linked)
print('compiler', raw.hex(), 'placed', linked.hex())
print('raw differences', [i for i in range(155) if raw[i] != target[i]])
assert raw != target and linked == target
for i in range(len(linked)):
    corrupt = linked.copy()
    corrupt[i] ^= 1
    assert corrupt != target
print('placed 155/155, 143 outside relocations, rejected 155 single-bit changes')
