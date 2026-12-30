"""Offline projection loop comparison. Run from repository root."""
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
tools = runpy.run_path(str(packet.parent/'collector-last-row/check.py'))
run, sha, md, node = (tools[k] for k in ('run', 'digest', 'MD', 'NODE'))
base = 0x5b80ea0
expected = tools['target'](base, 0x5b810ce, [0x4d55b90])
slots = {0x64df480: '6355830', 0x64df498: '141e264', 0x64df4a0: '635de30'}
for line in run('readelf', '-rW', node).splitlines():
    if line.startswith('000000000') and int(line.split()[0], 16) in slots:
        print(line)
        assert line.split()[2:] == ['R_X86_64_RELATIVE', slots.pop(int(line.split()[0], 16))]
assert not slots
plt = run('objdump', '-d', '-j', '.plt', node)
assert '00000000063f0a50 <_Unwind_Resume@plt>:' in plt
advance = ('Iterator$GT$4next', 0x5138730)
project = ('3hit17', 0x5a327a0)
edges = [(39, *advance), (74, *project), (89, *advance), (156, '_rjem_malloc', 0x64df480),
         (308, *advance), (331, *project), (405, 'do_reserve_and_handle', 0x5963a10),
         (515, 'handle_error', 0x64df498), (546, '_rjem_sdallocx', 0x64df4a0),
         (554, '_Unwind_Resume', 0x63f0a50)]
growth = packet.parent/'collector-growth'
src = packet/'hits.rs'
print(run('cargo', '--version').strip())


def build(directory, out):
    cargo = ['cargo', 'build', '--manifest-path', growth/'Cargo.toml', '--offline', '--locked',
             '--release', '-j4', '--target-dir', directory]
    print(*cargo)
    run(*cargo)
    deps = directory/'release/deps'
    exe = out/'hits'
    cmd = ['rustc', '--edition=2021', '-Clto=thin', '-Csave-temps', '-Copt-level=3',
           '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Cllvm-args=-inline-threshold=100']
    for name in ['node115_latency_ema_projection', 'tikv_jemallocator']:
        lib, = deps.glob(f'lib{name}-*.rlib')
        cmd.extend(['--extern', f'{name}={lib}'])
    cmd.extend(['-L', f'dependency={deps}', src])
    print(*cmd, '-o TMP/hits')
    run(*cmd, '-o', exe)
    rows = run(exe)
    print(rows, end='')
    hits = []
    for line in rows.splitlines():
        count, n, capacity = map(int, line.split()[1::2])
        hits.append(n)
        expected_capacity = 0
        for used in range(n):
            if used == expected_capacity:
                expected_capacity = max(4, expected_capacity*2)
        assert count == 2*n+2 and capacity == expected_capacity
        if n in (5, 9, 17, 33, 65):
            assert capacity != n and capacity != (n-1)
    assert hits == [0, 1, 3, 4, 5, 8, 9, 16, 17, 20, 21, 32, 33, 64, 65, 127]
    objs = sorted(out.glob('hits.hits.*-cgu.*.o'))
    sections = {}
    for obj in objs:
        for part in run('objdump', '-r', obj).split('RELOCATION RECORDS FOR [')[1:]:
            section, table = part.split(']:\n', 1)
            table = table.split('\n\n')[0]
            if section.startswith('.text.'):
                sections[section] = (obj, table)

    def extract(section):
        obj, table = sections[section]
        print(section, table, sep='\n')
        symbol = section.removeprefix('.text.').removeprefix('unlikely.')
        size, = [int(l.split()[1], 16) for l in run('nm', '-S', obj).splitlines()
                 if l.endswith(' '+symbol) and len(l.split()) == 4]
        code = bytearray()
        for line in run('objdump', '-s', '-j', section, obj).splitlines():
            if re.match('^ [0-9a-f]{4} ', line):
                assert int(line[1:5], 16) == len(code)
                code.extend(bytes.fromhex(line[6:41]))
        assert len(code) == size
        return bytes(code), table

    key, = [s for s, (_, t) in sections.items() if 'spec_from_iter' in s and '3hit17' in t]
    raw, table = extract(key)
    symbols = run('nm', '-S', exe).splitlines()
    def address(name):
        sym, = [l for l in symbols if l.endswith(' '+name)]
        print('linked', sym)
        return int(sym.split()[0], 16)
    local = address(key.removeprefix('.text.'))
    text, = [l for l in run('readelf', '-SW', exe).splitlines() if ' .text ' in l]
    va, offset = [int(x, 16) for x in text.split()[3:5]]
    linked = exe.read_bytes()[local-va+offset:][:len(raw)]
    placed = bytearray(raw)
    fields = []
    for line, (off, label, dest) in zip(table.splitlines()[1:], edges, strict=True):
        pos, kind, name = line.split()
        assert int(pos, 16) == off and label in name and name.endswith('-0x0000000000000004')
        direct = dest < 0x6400000
        assert kind == ('R_X86_64_PLT32' if direct else 'R_X86_64_GOTPCREL')
        assert raw[off:off+4] == bytes(4)
        assert raw[off-1] == 0xe8 if direct else raw[off-2:off] == b'\xff\x15'
        if direct and label != '_Unwind_Resume':
            assert local+off+4+struct.unpack_from('<i', linked, off)[0] == address(name.split('-')[0])
        fields.append(dict(offset=off, label=label, destination=dest, kind=kind, addend=-4))
        struct.pack_into('<i', placed, off, dest-base-off-4)
    assert placed == expected, (len(raw), [i for i,(a,b) in enumerate(zip(placed,expected)) if a!=b][:20])
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != expected
    for off, _, dest in edges:
        bad = placed.copy()
        struct.pack_into('<i', bad, off, dest+8-base-off-4)
        assert bad != expected
    equal = sum(x == y for x, y in zip(raw, expected))
    print(hex(base), 'raw', equal, 'placed', len(placed), 'rejected', len(raw), 'flips and', len(edges), 'wrong destinations')
    return raw, dict(label='Vec::spec_from_iter<Hits>', dependency='rust-alloc', start=base,
                     end=base+len(raw), size=len(raw), target_body_sha256=sha(expected),
                     source_sha256=sha(raw), source_offset=0, source_size=len(raw),
                     fields=fields, raw_equal=equal, placed_equal=len(raw))


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    raw, record = build(Path('work/i3906/growth-a'), Path(a))
    assert (raw, record) == build(Path('work/i3906/growth-b'), Path(b))
inputs = [src, growth/'Cargo.toml', growth/'Cargo.lock', tools['SRC'], tools['SRC'].with_name('line.rs')]
records = dict(target_sha256=tools['SHA'], inputs={str(p): sha(p.read_bytes()) for p in inputs}, bodies=[record])
for filename, value in [('compiler.hex', raw.hex()+'\n'), ('records.json', json.dumps(records, indent=2)+'\n')]:
    path = packet/filename
    if path.exists():
        assert path.read_text(encoding="utf-8") == value
    else:
        path.write_text(value, encoding="utf-8")
