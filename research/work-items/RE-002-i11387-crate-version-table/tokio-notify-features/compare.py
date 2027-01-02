"""Trace linked references, original object relocations and target FDE separately."""
from build import variants, additional, cleanup, jem, tcp, sys, Path, hashlib
import struct

VA = 0x5ce57c0
locations = {0x2ef: 0x64c5da0, 0x2f8: 0x64c5db8, 0x31f: 0x64c5d88,
             0x331: 0x64c5c38, 0x348: 0x64c5c50, 0x357: 0x64c5d58}
slots = {'RawMutex11unlock_slow': 0x64e0f38, 'RawMutex9lock_slow': 0x64e01f8,
         'NotifyWaitersList': 0x64ecbf8, 'unwrap_failed': 0x64df830,
         'panic_bounds_check': 0x64df620, 'panic_const_add_overflow': 0x64df520,
         'panic_in_cleanup': 0x64df4c0, 'WakeList$u20$as': 0x64ecbf0}


def paths(probe, name):
    image = probe.read_bytes()
    start, = [int(w[0], 16) for line in tcp.run('nm', '-S', probe).splitlines()
              if (w := line.split()) and w[-1] == name]
    for section, delta in [('.text', 4096), ('.data.rel.ro', 8192), ('.rodata', 0)]:
        row, = [w for line in tcp.run('objdump', '-h', probe).splitlines()
                if len(w := line.split()) > 5 and w[1] == section]
        assert int(row[3], 16)-int(row[5], 16) == delta
    for off, target in locations.items():
        field = start+off
        local = field+4+struct.unpack_from('<i', image, field-4096)[0]
        records = []
        for addr, blob, lines in [(local, image, tcp.run('readelf', '-Wr', probe).splitlines()),
                                  (target, tcp.image, tcp.rel)]:
            row, = [s for s in lines if s.startswith(f'{addr:016x} ') and 'R_X86_64_RELATIVE' in s]
            ptr = int(row.split()[-1], 16)
            raw = blob[addr-8192:addr-8192+24]
            _, size, line, col = struct.unpack('<QQII', raw)
            path = blob[ptr:ptr+size]
            assert len(path) == size and b'/src/' in path
            suffix = path.rsplit(b'/src/', 1)[1]
            print('descriptor', hex(off), row, raw.hex(), hashlib.sha256(path).hexdigest(), suffix, line, col)
            records.append((suffix, line, col))
        assert records[0] == records[1]


def mutex(folder, syms, guard, refs):
    lock = refs[535]
    assert 'RawMutex9lock_slow' in lock
    obj, = [o for o in sorted(folder.glob('probe.parking_lot-*.o'))
            if any(s.endswith(' T '+lock) for s in tcp.run('nm', '-S', o).splitlines())]
    sec = '.text.unlikely.'+lock
    raw = tcp.section(obj, sec)
    assert len(raw) == 1709
    syms[lock] = obj, len(raw)
    print('mutex', folder.name, len(raw), hashlib.sha256(raw).hexdigest())
    if folder.name == 'signal':
        _, start, target = tcp.frame(0x5bb59d0)
        assert start == 0x5bb59d0 and len(target) == 1693
        print('mutex target', target.hex())
        print('mutex object', raw.hex())
        print(tcp.run('objdump', '-r', obj).split(
            'RELOCATION RECORDS FOR ['+sec+']:')[1].split('\n\n')[0])
        cleanup.linked(syms, [(guard, {535: lock}), (lock, {})])
    return lock


def compare(folder):
    syms = jem.symbols(folder)
    guard, = [n for n in syms if 'NotifyGuard14notify_waiters' in n]
    big, = [n for n in syms if 'BigNotify14notify_waiters' in n]
    assert jem.refs(syms, big)[56] == guard
    refs = jem.refs(syms, guard)
    lock = mutex(folder, syms, guard, refs)
    obj, size = syms[guard]
    sec = '.text.'+guard
    data = tcp.section(obj, sec)
    assert size == len(data)
    waits = {k: v for k, v in refs.items() if 'NotifyWaitersList' in v}
    print('candidate', folder.name, size, hashlib.sha256(data).hexdigest(), waits)
    print('raw', data.hex())
    print('relocations', tcp.run('objdump', '-r', obj).split(
        'RELOCATION RECORDS FOR ['+sec+']:')[1].split('\n\n')[0])
    if size != 1086:
        assert size == 1064 and list(waits) == [1000]
        assert waits[1000].startswith('.text.') and data[999] == 0xe8
        print('unequal extent', size, 'no placement')
        return False
    assert list(waits) == [708, 1022] and waits[708] == waits[1022]
    edges = {k: refs[k] for k in [708, 948, 982, 1011, 1022]}
    edges[535] = lock
    cleanup.linked(syms, [(big, {56: guard}), (guard, edges)])
    paths(folder/'probe', guard)
    loc = {refs[k]: addr for k, addr in locations.items()}
    assert len(loc) == 6

    def resolve(kind, name):
        if kind == 'R_X86_64_PC32':
            return loc[name]
        if kind == 'R_X86_64_PLT32':
            if name == '_Unwind_Resume':
                return tcp.resolve(kind, name)
            assert 'WakeList..wake_all..DropGuard' in name
            return 0x5cef960
        assert kind == 'R_X86_64_GOTPCREL'
        dst, = [addr for label, addr in slots.items() if label in name]
        return dst

    tcp.check(obj, sec, VA, 26, resolve)
    jem.lsda(syms, guard, VA, 0x403110)
    return True


if __name__ == '__main__':
    tcp.caller(0x5cfcc86, VA, 0x64e01e8)
    for site in [0x5ce5a82, 0x5ce5bbc]:
        tcp.caller(site, 0x5ce6860, 0x64ecbf8)
    tcp.caller(0x5ce59d5, 0x5bb59d0, 0x64e01f8)
    tcp.caller(0x5ce5bf0, 0x5bb5650, 0x64e0f38)
    matched = [v for v in variants + additional if compare(Path(sys.argv[2])/v)]
    print('matched', matched)
    assert matched == ["fs+process", "full", "fs+process+io-std"]
