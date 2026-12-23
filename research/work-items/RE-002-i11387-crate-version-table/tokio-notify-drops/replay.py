"""RE-002 #11387. Resolve NotifyGuard cleanup targets in the signal link."""
from pathlib import Path
import importlib.util
import tempfile
import hashlib
import struct

spec = importlib.util.spec_from_file_location(
    'cleanup', Path(__file__).resolve().parents[1]/'tokio-signal-cleanup/replay.py')
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
jem, tcp = cleanup.jem, cleanup.tcp


def build(check):
    with tempfile.TemporaryDirectory(dir='work') as folder:
        tmp = Path(folder).resolve()
        jem.scope['build'](tmp)
        check(tmp)


def compare(tmp):
    syms = jem.symbols(tmp)
    guard, = [n for n in syms if 'NotifyGuard14notify_waiters' in n]
    refs = jem.refs(syms, guard)
    drop, wake, wait = refs[916], refs[990], refs[1000].removeprefix('.text.')
    assert drop == refs[958] and 'wake_all..DropGuard' in drop
    assert 'WakeList$u20$as' in wake and 'NotifyWaitersList' in wait
    syms[wait] = syms[guard][0], 214
    cleanup.linked(syms, [(guard, {916: drop, 958: drop, 990: wake, 1000: wait})])
    tcp.caller(0x5cfcc86, 0x5ce57c0, 0x64e01e8)
    for site in (0x5ce5b73, 0x5ce5b95):
        tcp.caller(site, 0x5cef960)
    tcp.caller(0x5ce5bb1, 0x5ceff70, 0x64ecbf0)
    for site in (0x5ce5a82, 0x5ce5bbc):
        tcp.caller(site, 0x5ce6860, 0x64ecbf8)
    tcp.caller(0x5ce68f1, 0x5bb59d0, 0x64e01f8)
    tcp.caller(0x5ce6928, 0x5bb5650, 0x64e0f38)
    tcp.caller(0x5ce68de, 0x1680c10, 0x64df830)
    tcp.caller(0x5ce6930, 0x1680cab, 0x64df4c0)
    locs = jem.refs(syms, wait)
    obj = syms[locs[38]][0]
    for off, addr, line, col in [(38, 0x64c5da0, 385, 61), (50, 0x64c5db8, 403, 73)]:
        sec = '.data.rel.ro.'+locs[off]
        data = tcp.section(obj, sec)
        actual = tcp.image[addr-8192:addr-8192+24]
        assert actual == struct.pack('<QQII', 0, 67, line, col)
        assert data[16:] == actual[16:] and data[8:16] != actual[8:16]
        row, = [r for r in tcp.rel if r.startswith(f'{addr:016x} ') and 'RELATIVE' in r]
        assert row.endswith(' 44aa38')
        path = tcp.image[0x44aa38:0x44aa38+67]
        symbol = tcp.run('objdump', '-r', obj).split('RELOCATION RECORDS FOR ['+sec+']:')[1].splitlines()[2].split()
        assert symbol[:2] == ['0000000000000000', 'R_X86_64_64']
        fileobj = syms[symbol[2]][0]
        sym, = [r.split() for r in tcp.run("objdump", "-t", fileobj).splitlines() if r.endswith(" "+symbol[2])]
        start = int(sym[0], 16)
        filename = tcp.section(fileobj, sym[3])[start:start+int(sym[4], 16)-1]
        assert len(filename) == int.from_bytes(data[8:16], 'little')
        assert all(p.endswith(b'/src/util/linked_list.rs') for p in (path, filename))
        print('location', row, data.hex(), actual.hex(), hashlib.sha256(path).hexdigest())

    def resolve(kind, name):
        if name == '_Unwind_Resume':
            return tcp.resolve(kind, name)
        if kind == 'R_X86_64_PC32':
            return {locs[38]: 0x64c5da0, locs[50]: 0x64c5db8}[name]
        assert kind == 'R_X86_64_GOTPCREL'
        dest, = [v for k, v in [('RawMutex9lock_slow', 0x64e01f8),
                 ('RawMutex11unlock_slow', 0x64e0f38), ('unwrap_failed', 0x64df830),
                 ('panic_in_cleanup', 0x64df4c0)] if k in name]
        return dest

    for name, va, table, count in [(drop, 0x5cef960, 0x403ee4, 2),
                                   (wake, 0x5ceff70, 0x403f5c, 2),
                                   (wait, 0x5ce6860, 0x4032a4, 8)]:
        tcp.check(syms[name][0], '.text.'+name, va, count, resolve)
        jem.lsda(syms, name, va, table)
    a = tcp.section(syms[drop][0], '.text.'+drop)
    b = tcp.section(syms[wake][0], '.text.'+wake)
    print('equal unplaced wake drops', a == b)
    assert tcp.frame(0x5cef960)[2] != tcp.frame(0x5ceff70)[2]


if __name__ == '__main__':
    jem.run = lambda _: build(compare)
    cleanup.run()
