"""RE-002 #11387: follow the parking_lot clock calls through the linked std object."""
import runpy
import sys
from pathlib import Path

u = runpy.run_path(str(Path(__file__).resolve().parents[1]/'parking-unlock-clock/replay.py'))
elf, ptr = u['elf'], u['ptr']
relative = u['relative'](elf.rel)
clock = 0x5c842e0
drop = 0x5c74b90
debug = 0x5ca5610


def imported(lines, symbol, version):
    row, = [line for line in lines if 'R_X86_64_GLOB_DAT' in line and
            line.endswith(' '+symbol+'@GLIBC_'+version+' + 0')]
    print(row)
    return int(row.split()[0], 16)


def check(root):
    so = root/'libprobe.so'
    probe = u['Probe'](so)
    dyn = elf.run('readelf', '-Wr', so).splitlines()
    obj, = sorted(root.glob('probe.std-*.o'))
    _, _, _, calls = u['mutex']['locate'](root, 'RawMutex11unlock_slow')
    name, = {s for _, _, s in calls if '8Timespec3now' in s}
    start, size = probe.symbols[name]
    assert size == 201
    code = probe.read(start, size)
    print('linked', name, hex(start), code.hex())
    refs = {51: (0x64c3350, 24), 62: (0x949294, 43), 69: (0x64c3270, 32),
            76: (0x64c3380, 24), 120: (0x949294, 43), 127: (0x64c3270, 32),
            134: (0x64c3368, 24)}
    mapping = {}
    for off, (dest, length) in refs.items():
        addr = ptr(code, start, off)
        sym, = [s for s, pair in probe.symbols.items() if pair == (addr, length) and s.startswith('anon.')]
        assert mapping.setdefault(sym, dest) == dest
        raw = probe.read(addr, length)
        pos = dest if length == 43 else dest-8192
        assert raw == elf.image[pos:pos+length]
        print('data', hex(off), hex(addr), hex(dest), raw.hex())
        if length == 24:
            count = int.from_bytes(raw[8:16], 'little')
            a, b = probe.rel[addr], relative[dest]
            text = probe.read(a, count)
            assert text == elf.image[b:b+count] and text != elf.image[b+1:b+1+count]
            print('pointee', hex(a), hex(b), count, text.hex(), 'reject +1')
    assert len(mapping) == 5
    vt = ptr(code, start, 69)
    assert vt == ptr(code, start, 127)
    assert (relative[0x64c3270], relative[0x64c3288]) == (drop, debug)
    child = probe.rel[vt]
    for field in (163, 183):
        assert code[field-1] == 0xe8 and ptr(code, start, field) == child
        elf.caller(clock+field-1, drop)
    _, _, target = elf.frame(drop)
    assert len(target) == 206
    print('extent mismatch target', hex(drop), len(target), target.hex())
    imports = {'clock_gettime': (15, '2.17'), '__errno_location': (99, '2.2.5')}
    slots = {'13unwrap_failed': (0x64df6a0, 0x1680c30), '16panic_in_cleanup': (0x64df4c0, 0x1680cab)}

    def resolve(kind, sym):
        if kind == 'R_X86_64_PC32':
            return mapping[sym]
        if kind == 'R_X86_64_PLT32':
            if sym == '_Unwind_Resume':
                return elf.resolve(kind, sym)
            assert 'drop_in_place' in sym and probe.symbols[sym] == (child, 138)
            print('extent mismatch linked', hex(child), 138, probe.read(child, 138).hex())
            return drop
        assert kind == 'R_X86_64_GOTPCREL'
        if sym in imports:
            off, version = imports[sym]
            assert code[off-2:off] == b'\xff\x15'
            assert ptr(code, start, off) == imported(dyn, sym, version)
            return imported(elf.rel, sym, version)
        (slot, dst), = [pair for key, pair in slots.items() if key in sym]
        assert relative[slot] == dst
        print('relative', hex(slot), hex(dst))
        return slot

    elf.check(obj, '.text.'+name, clock, 16, resolve)
    fde, _, _ = elf.frame(clock)
    assert elf.image[fde+16] == 4
    table = ptr(elf.image, 0, fde+17) - 4  # pcrel relative to field start
    lsda = elf.section(obj, '.gcc_except_table.'+name)
    assert table == 0x3ff0d8 and len(lsda) == 40 and lsda[:2] == bytes.fromhex('ff9b')
    actual = elf.image[table:table+40]
    assert lsda == actual and lsda != elf.image[table+1:table+41]
    print('LSDA', hex(table), lsda.hex(), actual.hex(), 'reject +1')
    fmt = probe.rel[vt+24]
    method, = [s for s, pair in probe.symbols.items() if pair == (fmt, 6) and '5ErrorNtNt' in s]
    jump = probe.read(fmt, 6)
    assert jump[:2] == b'\xff\x25'
    slot = ptr(jump, fmt, 2)
    print('vtable', hex(vt), hex(child), hex(fmt), jump.hex(), hex(slot), hex(probe.rel[slot]))
    assert probe.rel[vt+24] != child and relative[0x64c3288] != drop

    def thunk(kind, sym):
        assert kind == 'R_X86_64_GOTPCREL' and '14repr_bitpacked4Repr' in sym
        assert probe.symbols[sym] == (probe.rel[slot], 1229)
        assert relative[0x64e1878] == 0x5ca7ea0
        _, _, target_fmt = elf.frame(0x5ca7ea0)
        assert len(target_fmt) == 1237
        print('formatter linked', 1229, probe.read(probe.rel[slot], 1229).hex())
        print('formatter target', 1237, target_fmt.hex())
        return 0x64e1878

    elf.check(obj, '.text.'+method, debug, 1, thunk)


for n in ('2', '3'):
    print('parking_lot 0.12.'+n)
    check(Path(sys.argv[1])/('c'+n)/'cdylib')
