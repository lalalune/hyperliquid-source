"""RE-002 i11387. Static allocator crossover in parking_lot_core."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tomllib

family = Path(__file__).resolve().parents[1]
u = runpy.run_path(str(family/'parking-unlock-clock/replay.py'))
elf, ptr = u['elf'], u['ptr']
slots = u['relative'](elf.rel)
create, new = 0x5bb6400, 0x5bb6460
for site in (0x5bb476a, 0x5bb4a5f):
    elf.caller(site, create, 0x64ec158)
elf.caller(create+11, new)
for site in (0x5bb643b, 0x5bb644b):
    elf.caller(site, 0x635de30, 0x64df4a0)
native = json.loads((family.parent/'RE-002-node115-jemalloc-source-link/linked-comparison.json').read_text(encoding="utf-8"))
assert native['target_sha256'] == elf.digest
row, = [r for r in native['records'] if r['start'] == 0x635de30]
assert row['builds'][0]['symbol'] == '_rjem_sdallocx'
assert hashlib.sha256(elf.frame(0x635de30)[2]).hexdigest() == row['sha256']
print(row['id'], row['sha256'])
assert slots[0x64ec148] == 0x64fff28


def function(folder, needle):
    pair, = [(obj, s) for obj in folder.glob('probe.parking_lot_core-*.o')
             for s in elf.parts(obj) if s.startswith('.text.') and needle in s]
    return pair


def symbol(probe, key):
    pair, = [v for k, v in probe.symbols.items() if key in k]
    return pair


def compare(d, kind):
    folder = d/kind
    probe = u['Probe'](folder/'libprobe.so')
    obj, sec = function(folder, '16create_hashtable')
    start, size = symbol(probe, '16create_hashtable')
    linked = probe.read(start, size)
    print(kind, hex(start), size, linked.hex())
    wait, count = symbol(probe, 'Condvar19wait_until_internal')
    parent = probe.read(wait, count)
    for off in (0xfa, 0x3ef):
        assert parent[off:off+2] == b'\xff\x15'
        slot = ptr(parent, wait, off+2)
        assert probe.rel[slot] == start
        print('wait', hex(wait+off), parent[off:off+6].hex(), hex(slot), hex(start))
    table, length = symbol(probe, '9HashTable3new')
    assert linked[11] == 0xe8 and ptr(linked, start, 12) == table
    glob = ptr(linked, start, 0x16)
    assert symbol(probe, '9HASHTABLE') == (probe.rel[glob], 8)
    print('constructor', hex(table), length, 'HASHTABLE', hex(glob), hex(probe.rel[glob]))
    raw = elf.section(obj, sec)
    assert len(raw) == size
    if kind == 'system':
        assert size == 77 and size != len(elf.frame(create)[2])
        print('extent mismatch', raw.hex())
        for off in (0x32, 0x3b):
            addr = ptr(linked, start, off)
            line, = [r for r in elf.run('readelf', '-Wr', folder/'libprobe.so').splitlines()
                     if r.startswith(f'{addr:016x} ') and ' free@GLIBC_2.2.5 ' in r]
            print(line)
        return

    def resolve(kind, name):
        if '9HashTable3new' in name:
            assert kind == 'R_X86_64_PLT32'
            return new
        assert kind == 'R_X86_64_GOTPCREL'
        if '9HASHTABLE' in name:
            return 0x64ec148
        assert name == '_rjem_sdallocx'
        return 0x64df4a0

    elf.check(obj, sec, create, 4, resolve)
    for field in (0x3d, 0x4d):
        slot = ptr(linked, start, field)
        assert probe.rel[slot] == probe.symbols['_rjem_sdallocx'][0]
        print('sdallocx', hex(slot), hex(probe.rel[slot]))


for n in ('10', '12'):
    d = Path(sys.argv[1])/n
    lock = (d/'workspace/Cargo.lock').read_bytes()
    versions = {p['name']: p['version'] for p in tomllib.loads(lock.decode())['package']}
    assert versions['parking_lot_core'] == '0.9.'+n and versions['parking_lot'] == '0.12.3'
    print(hashlib.sha256(lock).hexdigest(), versions)
    for kind in ('system', 'jem'):
        compare(d, kind)
