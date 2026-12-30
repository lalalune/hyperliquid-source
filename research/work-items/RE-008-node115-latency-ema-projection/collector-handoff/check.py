"""Linked projection and storage handoff comparison. Run from repository root."""
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
tools = runpy.run_path(str(packet.parent/'collector-last-row/check.py'))
run, sha, md, node = (tools[k] for k in ('run', 'digest', 'MD', 'NODE'))
root = packet.parent
growth = root/'collector-growth'
src = packet/'handoff.rs'
node_data = node.read_bytes()
assert __debug__ and sha(node_data) == tools['SHA']
print(tools['SHA'], run('cargo', '--version').strip())
builder = 0x4d55b50
target = tools['target'](builder, 0x4d55cb2, [0x5a71e00])
instructions = {i.address: i for i in md.disasm(target, builder)}
for pc, dest in [(0x4d55b90, 0x5b80ea0), (0x4d55bb8, 0x5b2e730),
                 (0x4d55bf6, 0x5168480), (0x4d55c29, 0x5806a40),
                 (0x4d55c5d, 0x53e5360), (0x4d55c6f, 0x64eb270)]:
    op = instructions[pc]
    assert op.mnemonic == 'call'
    assert pc+op.size+int.from_bytes(op.bytes[-4:], 'little', signed=True) == dest
specs = {}
for folder in ('collector-linked', 'collector-build', 'collector-hits', 'collector-growth'):
    report = json.loads((root/folder/'records.json').read_text(encoding="utf-8"))
    assert report['target_sha256'] == tools['SHA']
    for spec in report.get('bodies', [report]):
        if spec.get('placed_equal'):
            specs[spec['start']] = spec
producer, loop, insertion, reserve, finish = 0x5a71d90, 0x5b80ea0, 0x53e5360, 0x5963a10, 0x5963650
specs[producer].update(fields=[
    dict(offset=off, label=name, destination=dest, kind='R_X86_64_PLT32', addend=-4)
    for off, name, dest in [(113, 'batch', builder), (129, 'consume', 0x4e3dfb0)]])
bounds = {int(a,16): int(b,16) for a,b in re.findall(r' FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)', run('readelf', '-wf', node))}
for addr, spec in specs.items():
    assert bounds[addr] == spec['end']
    print('FDE', hex(addr), hex(bounds[addr]))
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
    assert rows.endswith('late invalid denominator preserved prior 127 rows\n')
    assert len(rows.splitlines()) == 12
    objs = sorted(out.glob('hits.handoff.*-cgu.*.o'))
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

    sym = {s[3]: (int(s[0],16), int(s[1],16)) for l in run('nm','-S',exe).splitlines()
           if len(s := l.split()) == 4 and s[2] in ('T','t')}
    text, = [l for l in run('readelf','-SW',exe).splitlines() if ' .text ' in l]
    va, offset = [int(x,16) for x in text.split()[3:5]]
    binary = exe.read_bytes()
    names = {producer:'producer'}
    records, code = [], bytearray()
    for addr in (producer, builder, loop, insertion, reserve, finish):
        name = names[addr]
        section, = [s for s in sections if s in ('.text.'+name,'.text.unlikely.'+name)]
        raw, table = extract(section)
        pc, size = sym[name]
        assert size == len(raw)
        print("body", hex(addr), "local", hex(pc), "compiled", size, "target", bounds[addr]-addr)
        linked = binary[pc-va+offset:][:size]
        calls = {}
        for line in table.splitlines()[1:]:
            field, kind, ref = line.split()
            pos = int(field,16)
            label, suffix = ref.split('-0x')
            assert int(suffix,16) == 4 and raw[pos:pos+4] == bytes(4)
            calls[pos] = (kind,label)
            if kind == 'R_X86_64_PLT32' and label != '_Unwind_Resume':
                assert linked[pos-1] == 0xe8
                dest = pc+pos+4+struct.unpack_from('<i',linked,pos)[0]
                assert dest == sym[label][0]
                changed = bytearray(linked)
                changed[pos] ^= 1
                assert pc+pos+4+struct.unpack_from('<i',changed,pos)[0] != sym[label][0]
                print('linked', hex(pc+pos-1), linked[pos-1:pos+4].hex(), hex(dest), label)
        fields = {i for pos in calls for i in range(pos,pos+4)}
        assert all(x == y or i in fields for i,(x,y) in enumerate(zip(raw,linked, strict=True)))
        end = bounds[addr]
        expected = node_data[addr-4096:end-4096]
        result = dict(start=addr, end=end, size=len(expected), label=name, local_va=pc,
                      source_size=size, source_sha256=sha(raw), source_offset=len(code),
                      target_body_sha256=sha(expected), raw_equal=None, placed_equal=None,
                      dependency=None, fields=[])
        records.append(result)
        code.extend(raw)
        if addr == builder:
            assert size == 378 and len(expected) == 354
            for op in md.disasm(raw,0):
                print(hex(op.address),op.bytes.hex(),op.mnemonic,op.op_str or '-')
            assert op.address+op.size == size
            for off, child, fragment in [(81,loop,'spec_from_iter_nested'),(295,insertion,'insertion_sort_shift_left')]:
                kind, child_name = calls[off]
                assert kind == 'R_X86_64_PLT32' and fragment in child_name
                names[child] = child_name
            assert [next(k for k in ['compact_adjacent','shrink_to','BTreeMap','driftsort_main'] if k in calls[i][1])
                    for i in [122,169,249,311]] == ['compact_adjacent','shrink_to','BTreeMap','driftsort_main']
            continue
        spec = specs[addr]
        assert spec['target_body_sha256'] == sha(expected)
        assert size == len(expected) and len(calls) == len(spec['fields'])
        placed = bytearray(raw)
        for field in spec['fields']:
            pos, dest = field['offset'], field['destination']
            kind, label = calls[pos]
            assert kind == field['kind'] and field['label'] in label
            if dest in (builder, reserve, finish):
                names[dest] = label
            struct.pack_into('<i', placed, pos, dest-addr-pos-4)
        assert placed == expected
        for i in range(size):
            corrupt = placed.copy()
            corrupt[i] ^= 1
            assert corrupt != expected
        for pos in calls:
            corrupt = placed.copy()
            corrupt[pos] ^= 8
            assert corrupt != expected
        result.update(dependency=spec['dependency'], fields=spec['fields'],
                      raw_equal=sum(a==b for a,b in zip(raw,expected)), placed_equal=size)
        print(hex(addr), 'raw', result['raw_equal'], 'placed', size, 'flips rejected', size,
              'redirects rejected', len(calls))
    return code, records


with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    raw, bodies = build(Path('work/i3906/growth-a'), Path(a))
    assert (raw, bodies) == build(Path('work/i3906/growth-b'), Path(b))
inputs = [src, root/'collector-hits/hits.rs', growth/'Cargo.toml', growth/'Cargo.lock',
          tools['SRC'], tools['SRC'].with_name('line.rs')]
records = dict(target_sha256=tools['SHA'], inputs={str(p): sha(p.read_bytes()) for p in inputs}, bodies=bodies)
for filename, value in [('compiler.hex', raw.hex()+'\n'), ('records.json', json.dumps(records, indent=2)+'\n')]:
    path = packet/filename
    if path.exists():
        assert path.read_text(encoding="utf-8") == value
    else:
        path.write_text(value, encoding="utf-8")
