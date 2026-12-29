"""RE-002 i11387. Static placement of parking_lot ThinLTO objects."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'mio-tcp-imports'))
import replay as elf  # run this file as __main__


def locate(folder, needle):
    files = sorted(folder.glob('probe.parking_lot-*.o'))
    (file, name), = [(Path(w[0].split(':')[0]), w[-1])
                     for line in elf.run('nm', '-A', *files).splitlines()
                     if needle in line and ' T ' in line and (w := line.split())]
    sec, = [s for s in elf.parts(file) if s.startswith('.text.') and s.endswith(name)]
    rows = elf.run('objdump', '-r', file).split('RELOCATION RECORDS FOR ['+sec+']:')[1]
    rel = []
    for line in rows.split('\n\n')[0].splitlines()[2:]:
        off, kind, expr = line.split()
        symbol, addend = expr.rsplit('-', 1)
        assert int(addend, 16) == 4
        rel.append((int(off, 16), kind.removeprefix('R_X86_64_'), symbol))
    return file, name, elf.section(file, sec), rel


def relax(obj, name, tls, shift):
    # Only the TLS pair is measured in this partial GNU ld link.
    cores = sorted(obj.parent.glob('probe.parking_lot_core-*.o'))
    row, = [s for s in elf.run('nm', '-AS', *cores).splitlines() if s.endswith(' B '+tls)]
    core = Path(row.split(':')[0])
    assert int(row.split()[1], 16) == 48 and '11THREAD_DATA' in tls
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        script, section, out = [Path(tmp)/s for s in ('layout.ld', 'tls.o', 'link')]
        elf.run('objcopy', '-j', '.tbss.'+tls, core, section)
        script.write_text('SECTIONS { .tbss : { . += %d; *(.tbss.*) . += %d; } } INSERT AFTER .tdata;'
                          % (0xca8+shift, 0x4a8-shift), encoding="utf-8")
        unused = ['--defsym='+r.split()[-1]+'=0' for r in elf.run('readelf', '-Ws', obj).splitlines()
                  if 'HIDDEN' in r and ' UND ' in r]
        elf.run('ld', '-pie', '-z', 'noexecstack', '-e', '0', '--unresolved-symbols=ignore-all',
                '-T', script, *unused, obj, section, '-o', out)
        start, = [int(r.split()[0], 16) for r in elf.run('nm', out).splitlines() if r.endswith(' '+name)]
        base, = [int(w[3], 16) for r in elf.run('objdump', '-h', out).splitlines()
                 if len(w := r.split()) > 4 and w[1] == '.text']
        offset = start-base
        return elf.section(out, '.text')[offset:]


got = {'HASHTABLE': (0x64ec148, 0x64fff28), 'NUM_THREADS': (0x64ec168, 0x64fff20),
       'WordLock11unlock_slow': (0x64ec150, 0x5bb66b0), '16create_hashtable': (0x64ec158, 0x5bb6400),
       'WordLock9lock_slow': (0x64ec160, 0x5bb6790), 'ThreadData3new': (0x64ec170, 0x5bb6070),
       'panic_const_shr_overflow': (0x64e0820, 0x1681e20), 'panic_const_sub_overflow': (0x64df848, 0x1681e40),
       'panic_bounds_check': (0x64df620, 0x1680cbf)}
direct = {'16get_or_init_slow': 0x5bb5130, '8Timespec3now': 0x5c842e0, '12sub_timespec': 0x5c84210}
locations = {(352, 45): 0x64bd4f0, (352, 5): 0x64bd508, (363, 23): 0x64bd520, (390, 23): 0x64bd538}


def resolve(obj, kind, sym):
    if kind == 'PLT32':
        if sym == '_Unwind_Resume':
            return elf.resolve('R_X86_64_PLT32', sym)
        va, = [v for k, v in direct.items() if k in sym]
        assert elf.frame(va)[1] == va
        return va
    if kind == 'GOTPCREL':
        if sym in ('sched_yield', 'syscall'):
            return elf.resolve('R_X86_64_GOTPCREL', sym)
        (slot, dest), = [v for k, v in got.items() if k in sym]
        row, = [r for r in elf.rel if r.startswith(f'{slot:016x} ') and 'RELATIVE' in r and r.endswith(f' {dest:x}')]
        print(row)
        return slot
    assert kind == 'PC32'
    data = elf.section(obj, sym)
    addr = locations[struct.unpack('<II', data[16:])]
    actual = elf.image[addr-8192:addr-8192+24]
    assert actual[16:] == data[16:]
    row, = [r for r in elf.rel if r.startswith(f'{addr:016x} ') and 'RELATIVE' in r]
    path = int(row.split()[-1], 16)
    suffix = b'/src/parking_lot.rs'
    assert elf.image[path:path+int.from_bytes(actual[8:16], 'little')].endswith(suffix)
    print('location', row, data.hex(), actual.hex())
    return addr


def compare(root, needle, va, size, table, count, offset, negative):
    print("lock", hashlib.sha256((root/"workspace/Cargo.lock").read_bytes()).hexdigest())
    print(elf.run('ld', '--version').splitlines()[0])
    for crate in ('parking_lot', 'parking_lot_core'):
        fp, = (root/'release/.fingerprint').glob(crate+'-*/lib-'+crate+'.json')
        print(crate, json.loads(fp.read_text(encoding="utf-8"))['features'])
    _, start, target = elf.frame(va)
    assert start == va and len(target) == size
    print('target', target.hex())
    for kind, length in [('bin', negative), ('cdylib', size)]:
        obj, name, raw, rel = locate(root/kind, needle)
        print(kind, name, len(raw), raw.hex())
        assert len(raw) == length
        print('TLS', [r for r in rel if 'TP' in r[1] or 'TLS' in r[1]])
        if kind == 'bin':
            assert any(k == 'GOTTPOFF' for _, k, _ in rel)
            continue
        assert len(rel) == count and rel[0][:2] == (offset+4, 'TLSGD')
        assert rel[1] == (offset+12, 'PLT32', '__tls_get_addr')
        print('raw equal', sum(a == b for a, b in zip(raw, target)), '/', size)
        tls = rel[0][2]
        span = slice(offset, offset+16)
        link = bytearray(raw)
        link[span] = relax(obj, name, tls, 0)[span]
        wrong = relax(obj, name, tls, 8)[span]
        assert wrong != target[span] and link[span] == target[span]
        print('GNU ld TLS', link[span].hex(), 'rejected +8', wrong.hex())
        for off, typ, sym in rel[2:]:
            assert link[off:off+4] == bytes(4)
            dest = resolve(obj, typ, sym)
            print(hex(off), typ, sym, hex(dest))
            struct.pack_into('<i', link, off, dest-4-va-off)
        assert link == target, [i for i in range(size) if link[i] != target[i]][:20]
        for i in range(size):
            link[i] ^= 1
            assert link != target
            link[i] ^= 1
        print('placed equal', size, hashlib.sha256(link).hexdigest(), 'rejected flips', size)
        p, _, _ = elf.frame(va)
        assert elf.image[p+16] == 4 and p+17+struct.unpack_from('<i', elf.image, p+17)[0] == table
        lsda = elf.section(obj, '.gcc_except_table.'+name)
        actual = elf.image[table:table+len(lsda)]
        print('LSDA', hex(table), len(lsda), lsda.hex(), actual.hex())
        assert lsda == actual and lsda[4] ^ 1 != actual[4]


if __name__ == '__main__':
    elf.caller(0x5ce68f1, 0x5bb59d0, 0x64e01f8)
    elf.caller(0x5cfce2f, 0x5bb59d0, 0x64e01f8)
    compare(Path(sys.argv[1]), 'RawMutex9lock_slow', 0x5bb59d0, 1693, 0x3fb494, 30, 40, 1709)
