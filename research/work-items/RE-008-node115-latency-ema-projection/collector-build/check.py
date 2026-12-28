"""From project root, offline compiler comparison of the row builder."""
from pathlib import Path
import json
import re
import runpy
import struct
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
shared = runpy.run_path(str(here.parent/'collector-last-row/check.py'))
run, sha, node, md = (shared[k] for k in ('run', 'digest', 'NODE', 'MD'))
base = 0x4d55b50
target = shared['target'](base, 0x4d55cb2, [0x5a71e00])
ops = {i.address: i for i in md.disasm(target, base)}
for pc, dest in [(0x4d55b90, 0x5b80ea0), (0x4d55bb8, 0x5b2e730),
                 (0x4d55bf6, 0x5168480), (0x4d55c29, 0x5806a40),
                 (0x4d55c5d, 0x53e5360), (0x4d55c6f, 0x64eb270)]:
    op = ops[pc]
    assert op.mnemonic == 'call'
    assert pc + op.size + int.from_bytes(op.bytes[-4:], 'little', signed=True) == dest
    assert pc + op.size + (int.from_bytes(op.bytes[-4:], 'little', signed=True) ^ 1) != dest
for line in run('readelf', '-rW', node).splitlines():
    if line.startswith('00000000064dfb50 '):
        print(line)
        assert 'GLOB_DAT' in line and 'memcmp@' in line
        slot = 0x64dfb50
    if line.startswith('00000000064eb270 '):
        print(line)
        assert line.split()[2:] == ['R_X86_64_RELATIVE', '4f41090']
        drift = 0x4f41090
small = 0x53e5360
for addr, end in [(small, 0x53e5461), (drift, 0x4f411a4)]:
    fde, = [l for l in run('readelf', '-wf', node).splitlines()
            if f'pc={addr:016x}..{end:016x}' in l and ' FDE ' in l]
    body = node.read_bytes()[addr-4096:end-4096]
    print(fde, sha(body))
    if addr == small:
        insertion = body
        for i in md.disasm(body, addr):
            print(hex(i.address), i.bytes.hex(), (i.mnemonic + ' ' + i.op_str).rstrip())
        assert i.address+i.size == end

lib = Path('src/node115-latency-ema-projection')
src = here/'batch.rs'
release = lib/'target/release'
run('cargo', 'build', '--locked', '--offline', '--release', '--manifest-path', lib/'Cargo.toml')
cmd = ['rustc', '-O', '--edition', '2021', '--crate-type', 'rlib', '-Ccodegen-units=16',
       '-L', f'dependency={release}/deps', '--extern',
       f'node115_latency_ema_projection={release}/libnode115_latency_ema_projection.rlib', src]
print(*cmd, '-o TMP/b.rlib')


def build():
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp)/'b.rlib'
        run(*cmd, '-o', obj)
        reloc = run('objdump', '-r', obj)
        dump = run('objdump', '-s', obj)
        symbols = run('nm', '-S', obj)

        def extract(name):
            section = '.text.' + name
            rel = reloc.split(f'RELOCATION RECORDS FOR [{section}]:\n')[1].split('\n\n')[0]
            print(rel)
            lines = dump.split(f'Contents of section {section}:\n')[1].splitlines()
            code = bytearray()
            for line in lines:
                if not re.match('^ [0-9a-f]{4} ', line):
                    break
                assert int(line[1:5], 16) == len(code)
                code.extend(bytes.fromhex(line[6:41]))
            sym, = [s for s in symbols.splitlines() if s.endswith(' T '+name)]
            assert len(code) == int(sym.split()[1], 16)
            return bytes(code), rel

        batch, rel = extract('batch')
        name, = re.findall(r'(_ZN4core\w+insertion_sort_shift_left\w+)-0x', rel)
        sort, field = extract(name)
        assert field.splitlines()[1:] == ['000000000000004a R_X86_64_GOTPCREL  memcmp-0x0000000000000004']
        assert all(label in rel for label in ('compact_adjacent', 'driftsort_main', 'shrink_to', 'from_iter'))
        return batch, sort


batch, sort = build()
assert (batch, sort) == build()
for i in md.disasm(batch, 0):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + ' ' + i.op_str).rstrip())
assert len(batch) == 366 and len(target) == 354
assert len(sort) == len(insertion) == 257 and sort[74:78] == bytes(4)
placed = bytearray(sort)
struct.pack_into('<i', placed, 74, slot-(small+78))
assert placed == insertion
for i in range(len(sort)):
    bad = placed.copy()
    bad[i] ^= 1
    assert bad != insertion
assert struct.pack('<i', slot+8-(small+78)) != insertion[74:78]
raw = sum(a == b for a, b in zip(sort, insertion))
print('builder extent mismatch', len(batch), len(target), 'insertion raw', raw,
      'placed 257/257, rejected 257 bit flips, wrong slot and six caller changes')
records = dict(target_sha256=shared['SHA'], inputs={str(p): sha(p.read_bytes()) for p in
               [src, lib/'lib.rs', lib/'line.rs', lib/'Cargo.lock']}, bodies=[])
for addr, label, dep, actual, compiled, offset in [
        (base, 'batch', None, target, batch, 0),
        (small, 'insertion_sort_shift_left', 'rust-core', insertion, sort, len(batch))]:
    records['bodies'].append(dict(start=addr, end=addr+len(actual), label=label, dependency=dep,
        size=len(actual), source_size=len(compiled), source_offset=offset, source_sha256=sha(compiled),
        target_body_sha256=sha(actual), raw_equal=raw if dep else None, placed_equal=257 if dep else None,
        fields=[dict(offset=74, kind='R_X86_64_GOTPCREL', label='memcmp', destination=slot, addend=-4)] if dep else []))
for name, value in [('compiler.hex', (batch+sort).hex()+'\n'),
                    ('records.json', json.dumps(records, indent=2)+'\n')]:
    out = here/name
    if out.exists():
        assert out.read_text(encoding="utf-8") == value
    else:
        out.write_text(value, encoding="utf-8")
