"""RE-002 #11387. Join both constructors and the unwind drop to Condvar."""
import runpy
import sys
from pathlib import Path

c = runpy.run_path(str(Path(__file__).resolve().parents[1]/'parking-table-allocator/compare.py'))
elf, u = c['elf'], c['u']
m = u['mutex']
m['got'].update({'panic_const_add_overflow': (0x64df520, 0x1681da0),
                 'panic_const_mul_overflow': (0x64df870, 0x1681dc0),
                 '_rjem_sdallocx': (0x64df4a0, 0x635de30)})
m['locations'].update({(179, 27): 0x64bd550, (270, 35): 0x64bd568,
                       (352, 45): 0x64bd580, (352, 5): 0x64bd598, (330, 12): 0x64bd5b0})
thread, drop = 0x5bb6070, 0x5bb68e0
elf.caller(0x5bb4c6a, thread, 0x64ec170)
elf.caller(0x5bb6223, c['new'])
elf.caller(0x5bb63e8, drop)
elf.caller(0x5bb68fc, 0x635de30, 0x64df4a0)


def landing(data, table, grow):
    # The two constructor LSDAs use a one-byte length and ULEB call sites.
    assert table[:4] == bytes.fromhex('ffff0122')
    stream = iter(table[4:38])

    def value():
        v = 0
        for shift in range(0, 21, 7):
            b = next(stream)
            v |= (b & 127) << shift
            if b < 128:
                return v
        raise AssertionError

    rows = [[value() for _ in range(4)] for _ in range(6)]
    assert not list(stream)
    starts = {i.address for i in elf.md.disasm(data, 0)}
    assert all(not action and begin+size <= len(data) and pad in starts
               for begin, size, pad, action in rows)
    active, = [r for r in rows if r[0] <= grow < r[0]+r[1]]
    print('call sites', rows, 'grow', hex(grow), 'pad', hex(active[2]))
    assert data[grow:grow+2] == b'\xff\x15'
    return active[2]


def check(folder):
    print('release', folder.parent.name)
    probe = u['Probe'](folder/'libprobe.so')
    obj, sec = c['function'](folder, '10ThreadData3new')
    child, dsec = c['function'](folder, 'drop_in_place')
    addr, length = c['symbol'](probe, '10ThreadData3new')
    wait, count = c['symbol'](probe, 'Condvar19wait_until_internal')
    parent = probe.read(wait, count)
    slot = u['ptr'](parent, wait, 0x5fc)
    assert parent[0x5fa:0x5fc] == b'\xff\x15' and probe.rel[slot] == addr
    print('incoming', hex(wait+0x5fa), parent[0x5fa:0x600].hex(), hex(slot), hex(addr))
    code = probe.read(addr, length)
    for field, name in [(0x1b4, '9HashTable3new'), (0x379, 'Box$LT$parking_lot_core')]:
        dest, size = c['symbol'](probe, name)
        assert code[field-1] == 0xe8 and u['ptr'](code, addr, field) == dest
        print('child', name, hex(addr+field-1), code[field-1:field+4].hex(), hex(dest), size)

    def resolve(kind, name):
        if kind == 'R_X86_64_PLT32':
            if name == dsec:
                return drop
            if '9HashTable3new' in name:
                return c['new']
        return m['resolve'](obj, kind.removeprefix('R_X86_64_'), name)

    elf.check(obj, sec, thread, 28, resolve, 0x3fb4c8)
    elf.check(child, dsec, drop, 2, resolve)
    code = probe.read(dest, size)
    for field, opcode in [(30, b'\xff\x15'), (47, b'\xff\x25')]:
        assert code[field-2:field] == opcode
        slot = u['ptr'](code, dest, field)
        assert probe.rel[slot] == probe.symbols['_rjem_sdallocx'][0]
        print('cleanup', hex(dest+field-2), opcode.hex(), hex(slot), hex(probe.rel[slot]))

    fde, start, target = elf.frame(c['new'])
    assert elf.image[fde+16] == 4 and u['ptr'](elf.image, 0, fde+17)-4 == 0x3fb4e4
    target_table = elf.image[0x3fb4e4:0x3fb50c]
    print('constructor target', len(target), target.hex(), target_table.hex())
    for kind, expected in [('system', 645), ('jem', 589)]:
        file, section = c['function'](folder.parent/kind, '9HashTable3new')
        raw = elf.section(file, section)
        lsda = elf.section(file, section.replace('.text.', '.gcc_except_table.'))
        print('constructor', kind, len(raw), raw.hex(), len(lsda), lsda.hex())
        assert len(raw) == expected != len(target) and lsda != target_table
        if kind == 'jem':
            assert landing(target, target_table, 0x12c) == 0x215
            assert landing(raw, lsda, 0x130) == 0x214
            assert target[0x132:0x137] == bytes.fromhex('488b442408')
            assert raw[0xe8:0xed] == bytes.fromhex('488b4c2408')
            assert c['slots'][u['ptr'](target, start, 0x12e)] == 0x5bb6920
            row, = [r for r in elf.run('objdump', '-r', file).splitlines()
                    if r.startswith('0000000000000132 ') and '8grow_one' in r]
            print(row)
            for base, data in [(start, target), (0, raw)]:
                ins = list(elf.md.disasm(data, base))
                assert len(ins) == 156 and sum(i.size for i in ins) == len(data)
                for i in ins:
                    if 0xe0 <= i.address-base < 0x139:
                        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


for release in ('10', '12'):
    check(Path(sys.argv[1])/release/'jem')
