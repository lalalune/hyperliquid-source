"""Replay from repo root with two empty build directories under ignored work/."""
from pathlib import Path
import json
import re
import runpy
import struct

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
tools = runpy.run_path(str(packet.parent/'collector-last-row/check.py'))
run, sha, md, node = (tools[k] for k in ('run', 'digest', 'MD', 'NODE'))
parent, reserve, finish = 0x5b80ea0, 0x5963a10, 0x5963650
target = {parent: tools['target'](parent, 0x5b810ce, [0x4d55b90])}
data = node.read_bytes()
frames = run('readelf', '-wf', node).splitlines()
for start, stop in [(reserve, 0x5963a9e), (finish, 0x5963739)]:
    fde, = [l for l in frames if ' FDE ' in l and f'pc={start:016x}..{stop:016x}' in l]
    target[start] = data[start-4096:stop-4096]
    print(fde, sha(target[start]))
    for op in md.disasm(target[start], start):
        print(hex(op.address), op.bytes.hex(), (op.mnemonic+' '+op.op_str).rstrip())
    assert op.address+op.size == stop
slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
         0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0}
for line in run('readelf', '-rW', node).splitlines():
    if line.startswith('000000000') and int(line.split()[0], 16) in slots:
        print(line)
        assert line.split()[2:] == ['R_X86_64_RELATIVE', f'{slots.pop(int(line.split()[0], 16)):x}']
assert not slots
ops = {op.address: op for op in md.disasm(target[parent], parent)}
for address, dest in [(0x5b80f3a, 0x64df480), (0x5b81034, reserve), (0x5b810c0, 0x64df4a0)]:
    op = ops[address]
    assert op.mnemonic == 'call'
    assert address+op.size+int.from_bytes(op.bytes[-4:], 'little', signed=True) == dest
assert [ops[a].op_str for a in (0x5b80f35, 0x5b8101e, 0x5b81023, 0x5b81028)] == [
    'edi, 0x80', 'edx, 1', 'ecx, 8', 'r8d, 0x20']
print(run('cargo', '--version').strip())
labels = {parent: 'spec_from_iter', reserve: 'do_reserve_and_handle', finish: 'finish_grow'}
fields = {reserve: [(19, 'handle_error', 0x64df498), (96, 'finish_grow', finish),
                    (138, 'handle_error', 0x64df498)],
          finish: [(111, '_rjem_rallocx', 0x64df580), (125, '_rjem_realloc', 0x64df588),
                   (168, '_rjem_mallocx', 0x64df590), (179, '_rjem_malloc', 0x64df480)]}


def build(directory):
    cmd = ['cargo', 'rustc', '--manifest-path', packet/'Cargo.toml', '--offline', '--locked',
           '--release', '-j4', '--target-dir', directory, '--', '-Csave-temps']
    print(*cmd)
    run(*cmd)
    out = directory/'release'
    rows = run(out/'project_rows')
    print(rows, end='')
    hits = []
    for line in rows.splitlines():
        count, n, capacity = map(int, line.split()[1::2])
        hits.append(n)
        expected = 0
        for used in range(n):
            if used == expected:
                expected = max(4, expected*2)
        assert count == 2*n+2 and capacity == expected
        if n in (5, 9, 17, 33, 65):
            assert capacity != n and capacity != (n-1)
    assert hits == [0, 1, 3, 4, 5, 8, 9, 16, 17, 20, 21, 32, 33, 64, 65, 127]
    objs = sorted((out/'deps').glob('project_rows-*.project_rows.*-cgu.*.o'))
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

    key, = [s for s, (_, t) in sections.items() if 'spec_from_iter' in s and
            'project_rows..Keys' in t and 'do_reserve_and_handle' in t]
    bodies = {}
    addresses = {}
    exe = out/'project_rows'
    symbols = run('nm', '-S', exe).splitlines()
    for start in (parent, reserve, finish):
        code, table = extract(key)
        bodies[start] = code
        symbol = key.removeprefix('.text.').removeprefix('unlikely.')
        sym, = [l for l in symbols if l.endswith(' '+symbol)]
        print('linked', sym)
        addresses[start] = int(sym.split()[0], 16)
        assert int(sym.split()[1], 16) == len(code)
        if start in fields:
            lines = table.splitlines()[1:]
            assert len(lines) == len(fields[start])
            for line, (offset, label, dest) in zip(lines, fields[start]):
                pos, kind, name = line.split()
                assert int(pos, 16) == offset and label in name and name.endswith('-0x0000000000000004')
                assert kind == ('R_X86_64_PLT32' if dest == finish else 'R_X86_64_GOTPCREL')
        if start != finish:
            label = labels[reserve if start == parent else finish]
            name, = [line.split()[2].split('-0x')[0] for line in table.splitlines() if label in line]
            key = '.text.unlikely.'+name
    text, = [l for l in run('readelf', '-SW', exe).splitlines() if ' .text ' in l]
    va, offset = [int(x, 16) for x in text.split()[3:5]]
    binary = exe.read_bytes()
    for start, field, end in [(parent, 0x193, reserve), (reserve, 96, finish)]:
        pc = addresses[start]+field
        pos = pc-va+offset
        assert binary[pos-1] == 0xe8
        dst = pc+4+struct.unpack_from('<i', binary, pos)[0]
        print(hex(pc-1), binary[pos-1:pos+4].hex(), 'call', hex(dst))
        assert dst == addresses[end]
    return bodies


a = build(Path('work/i3906/growth-a'))
assert a == build(Path('work/i3906/growth-b'))
inputs = [packet/name for name in ('src/main.rs', 'Cargo.lock', 'Cargo.toml')]
inputs += [tools['SRC'], tools['SRC'].with_name('line.rs')]
records = dict(target_sha256=tools['SHA'], inputs={str(p): sha(p.read_bytes()) for p in inputs}, bodies=[])
compiled = bytearray()
assert len(a[parent]) == 560 and len(target[parent]) == 558
for start, raw in a.items():
    expected = target[start]
    record = dict(label=labels[start], dependency='rust-alloc', start=start, end=start+len(expected),
                  size=len(expected), target_body_sha256=sha(expected), source_sha256=sha(raw),
                  source_offset=len(compiled), source_size=len(raw), fields=[], raw_equal=None, placed_equal=None)
    compiled.extend(raw)
    records['bodies'].append(record)
    if start == parent:
        print('collector unmatched 560 versus 558')
        for op in md.disasm(raw, 0):
            print(hex(op.address), op.bytes.hex(), (op.mnemonic+' '+op.op_str).rstrip())
        assert op.address+op.size == len(raw)
        continue
    placed = bytearray(raw)
    for off, label, dest in fields[start]:
        assert raw[off:off+4] == bytes(4)
        direct = dest == finish
        assert raw[off-1] == 0xe8 if direct else raw[off-2:off] == b'\xff\x15'
        struct.pack_into('<i', placed, off, dest-start-off-4)
        record['fields'].append(dict(offset=off, label=label, destination=dest, addend=-4,
                                     kind='R_X86_64_PLT32' if direct else 'R_X86_64_GOTPCREL'))
    assert placed == expected
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != expected
    for off, label, dest in fields[start]:
        bad = placed.copy()
        struct.pack_into('<i', bad, off, dest+8-start-off-4)
        assert bad != expected
    record.update(raw_equal=sum(x == y for x, y in zip(raw, expected)), placed_equal=len(placed))
    print(hex(start), 'raw', record['raw_equal'], 'placed', len(placed),
          'rejected', len(raw), 'flips and', len(fields[start]), 'wrong destinations')
for filename, value in [('compiler.hex', compiled.hex()+'\n'),
                        ('records.json', json.dumps(records, indent=2)+'\n')]:
    path = packet/filename
    if path.exists():
        assert path.read_text(encoding="utf-8") == value
    else:
        path.write_text(value, encoding="utf-8")
