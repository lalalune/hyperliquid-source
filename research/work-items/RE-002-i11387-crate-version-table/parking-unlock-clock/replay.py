"""RE-002 #11387. Static Condvar -> unlock -> clock comparison."""
import runpy
import struct
import sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
mutex = runpy.run_path(str(base/'parking-mutex-tls/replay.py'))
elf = mutex['elf']
mutex['got']['13expect_failed'] = (0x64df770, 0x1680bd0)


def relative(lines):
    return {int(w[0], 16): int(w[3], 16) for line in lines
            if len(w := line.split()) == 4 and w[2] == 'R_X86_64_RELATIVE'}


def ptr(code, start, field):
    return start + field + 4 + struct.unpack_from('<i', code, field)[0]


class Probe:
    def __init__(self, file):
        self.symbols = {w[3]: (int(w[0], 16), int(w[1], 16))
                        for line in elf.run('nm', '-S', file).splitlines()
                        if len(w := line.split()) == 4}
        self.rel = relative(elf.run('readelf', '-Wr', file).splitlines())
        self.sections = [(int(w[3], 16), elf.section(file, w[1]))
                         for line in elf.run('objdump', '-h', file).splitlines()
                         if len(w := line.split()) >= 7 and w[1] in ('.text', '.rodata', '.data.rel.ro')]

    def read(self, va, size):
        data, = [b[va-start:va-start+size] for start, b in self.sections
                 if start <= va and va+size <= start+len(b)]
        return data


def unlock(root):
    probe = Probe(root/'cdylib/libprobe.so')
    _, parent, _, calls = mutex['locate'](root/'cdylib', 'Condvar19wait_until_internal')
    obj, name, raw, reloc = mutex['locate'](root/'cdylib', 'RawMutex11unlock_slow')
    assert (0x5bb, 'GOTPCREL', name) in calls
    wait, extent = probe.symbols[parent]
    body = probe.read(wait, extent)
    start, size = probe.symbols[name]
    slot = ptr(body, wait, 0x5bb)
    assert extent == 1677 and body[0x5b9:0x5bb] == b'\xff\x15'
    assert probe.rel[slot] == start and size == len(raw) == 885
    print('wait edge', hex(wait+0x5b9), body[0x5b9:0x5bf].hex(), hex(slot), hex(start), name)
    linked = probe.read(start, size)
    _, _, binary, other = mutex['locate'](root/'bin', 'RawMutex11unlock_slow')
    assert binary == raw and other == reloc
    print('bin/cdylib identical object body and relocations')
    targets = relative(elf.rel)
    clock, = {s for _, k, s in reloc if k == 'PLT32' and '8Timespec3now' in s}
    for off in (0x18b, 0x1fc, 0x2a4):
        assert (off, 'PLT32', clock) in reloc and linked[off-1] == 0xe8
        assert probe.symbols[clock] == (ptr(linked, start, off), 201)
        print('clock edge', hex(start+off-1), linked[off-1:off+4].hex(), hex(probe.symbols[clock][0]))
        elf.caller(0x5bb5650+off-1, 0x5c842e0)

    def resolve(kind, sym):
        if kind != 'R_X86_64_PC32':
            return mutex['resolve'](obj, kind.removeprefix('R_X86_64_'), sym)
        off, = [o for o, _, s in reloc if s == sym]
        addr = ptr(linked, start, off)
        if off == 0x338:
            assert probe.symbols[sym] == (addr, 40)
            msg = probe.read(addr, 40)
            assert elf.image.count(msg) == 1 and elf.image.index(msg) == 0x94a2c1
            print('literal', hex(addr), msg.hex())
            return 0x94a2c1
        if off == 0x33f:
            assert probe.symbols[sym] == (addr, 24)
            dest = 0x64c4090
        else:
            dest = mutex['resolve'](obj, 'PC32', sym)
        record = probe.read(addr, 24)
        actual = elf.image[dest-8192:dest-8192+24]
        assert actual[16:] == record[16:] and actual[:8] == record[:8] == bytes(8)
        length = int.from_bytes(record[8:16], 'little')
        path = probe.read(probe.rel[addr], length)
        ref = elf.image[targets[dest]:targets[dest]+int.from_bytes(actual[8:16], 'little')]
        print('record', hex(addr), hex(dest), record.hex(), hex(probe.rel[addr]), hex(targets[dest]),
              length, 'common suffix', path.endswith(b'/src/parking_lot.rs'))
        if off == 0x33f:
            assert actual == record and path == ref and length == 71 and path.endswith(b'/library/std/src/time.rs')
            assert struct.unpack('<II', actual[16:]) == (429, 33)
            assert elf.image[targets[dest]+1:targets[dest]+1+length] != path
            print('exact path', path.hex(), 'rejected shifted pointer')
        else:
            assert len(path) != len(ref) and path.endswith(b'/src/parking_lot.rs')
        return dest

    sec, = [s for s in elf.parts(obj) if s.startswith('.text.') and s.endswith(name)]
    elf.check(obj, sec, 0x5bb5650, 22, resolve)


if __name__ == '__main__':
    elf.caller(0x5bb4c29, 0x5bb5650, 0x64e0f38)
    for n in ('2', '3'):
        print('parking_lot 0.12.'+n)
        unlock(Path(sys.argv[1])/('c'+n))
