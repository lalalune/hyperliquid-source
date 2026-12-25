"""RE-002 #11387. One shared link for the Condvar and constructor paths."""
from pathlib import Path
import runpy
import struct
import sys

family = Path(__file__).resolve().parents[1]
u = runpy.run_path(str(family/'parking-unlock-clock/replay.py'))
m, elf, ptr = u['mutex'], u['elf'], u['ptr']
wait, lock = 0x5bb4670, 0x5bb59d0
m['got'].update({'RawMutex11unlock_slow': (0x64e0f38, 0x5bb5650),
                 'RawMutex9lock_slow': (0x64e01f8, lock), 'panic_fmt': (0x64df6b8, 0x1680e80)})
ordinary = m['locations'].copy()
cond = {(352, 45): 0x64bd308, (352, 5): 0x64bd320, (363, 23): 0x64bd338,
        (390, 23): 0x64bd3c8}
edges = {'16create_hashtable': ([0xe9], [0xfa, 0x3ef]),
         'RawMutex11unlock_slow': ([0x4e5], [0x5b9]),
         'RawMutex9lock_slow': ([0x4bc], [0x5ce]),
         'ThreadData3new': ([0x503], [0x5fa])}


def place(obj, name, raw, rel, va, offset, table):
    fde, start, target = elf.frame(va)
    assert start == va and len(target) == len(raw)
    print('target', hex(va), target.hex())
    print('raw equal', sum(a == b for a, b in zip(raw, target)), len(raw))
    assert rel[0][:2] == (offset+4, 'TLSGD') and rel[1] == (offset+12, 'PLT32', '__tls_get_addr')
    placed = bytearray(raw)
    tls = slice(offset, offset+16)
    placed[tls] = m['relax'](obj, name, rel[0][2], 0)[tls]
    assert placed[tls] != m['relax'](obj, name, rel[0][2], 8)[tls]
    m['locations'].clear()
    m['locations'].update(cond if va == wait else ordinary)
    for off, kind, symbol in rel[2:]:
        assert raw[off:off+4] == bytes(4)
        if kind == 'PC32' and symbol.startswith('.rodata.'):
            data = elf.section(obj, symbol)
            dest = 0x93fcf0
            assert len(data) == 62 and elf.image.count(data) == 1 and elf.image.index(data) == dest
        elif kind == 'PC32' and elf.section(obj, symbol)[16:] == struct.pack('<II', 349, 13):
            dest = 0x64bd2f0
            assert u['relative'](elf.rel)[dest] == 0x434e81
            assert elf.image[dest-8192+16:dest-8192+24] == struct.pack('<II', 349, 13)
            assert elf.image[0x434e81:0x434e81+64].endswith(b'/src/condvar.rs')
        else:
            dest = m['resolve'](obj, kind, symbol)
        print(hex(off), kind, symbol, hex(dest))
        struct.pack_into('<i', placed, off, dest-va-off-4)
    assert placed == target
    assert elf.image[fde+16] == 4 and fde+17+struct.unpack_from("<i", elf.image, fde+17)[0] == table
    data = elf.section(obj, '.gcc_except_table.'+name)
    assert len(data) == (64 if va == wait else 52) and elf.image[table:table+len(data)] == data
    for i in range(len(raw)):
        placed[i] ^= 1
        assert placed != target
        placed[i] ^= 1
    print('placed and flips', len(raw), 'LSDA', hex(table), data.hex())


def check(folder, split):
    probe = u['Probe'](folder/'libprobe.so')
    units = [len(list(folder.glob('probe.'+crate+'-*.o'))) for crate in ('parking_lot', 'parking_lot_core')]
    print('split', split, 'objects', units)
    assert units[1] == 1 and (units[0] > 1 if split else units[0] == 1)
    for needle, va, size, offset, table in [('Condvar19wait_until_internal', wait, (1442, 1677), 41, 0x3fb454),
                                            ('RawMutex9lock_slow', lock, (1514, 1693), 40, 0x3fb494)]:
        obj, name, raw, rel = m['locate'](folder, needle)
        addr, length = probe.symbols[name]
        print(name, hex(addr), length, raw.hex())
        assert length == len(raw) == size[split]
        if va == wait:
            linked = probe.read(addr, length)
            for key, choices in edges.items():
                refs = [(off-2, sym) for off, k, sym in rel if key in sym and k == 'GOTPCREL']
                assert [i for i, _ in refs] == choices[split]
                for i, sym in refs:
                    slot = ptr(linked, addr, i+2)
                    assert linked[i:i+2] == b'\xff\x15' and probe.rel[slot] == probe.symbols[sym][0]
                    print(key, hex(i), linked[i:i+6].hex(), hex(slot), hex(probe.rel[slot]))
                    if split:
                        got, dest = m['got'][key]
                        elf.caller(va+i, dest, got)
        if split:
            place(obj, name, raw, rel, va, offset, table)


elf.caller(0x5a34b5b, wait, 0x64e73b8)
for version in ('10', '12'):
    for i, root in enumerate(sys.argv[1:3]):
        check(Path(root)/version/'jem', bool(i))
