"""Run at repository root. Only the compiler and linker build executables."""
import bisect
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
D = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
digest = lambda b: hashlib.sha256(b).hexdigest()
load = lambda p: json.loads(p.read_bytes())
node = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(node) == SHA
elf = ELFFile(io.BytesIO(node))


def read(e, name, va, n):
    s = e.get_section_by_name(name)
    off = va - s['sh_addr']
    assert 0 <= off <= s.data_size - n
    e.stream.seek(s['sh_offset'] + off)
    return e.stream.read(n)


def dynamic(e):
    sec = e.get_section_by_name('.rela.dyn')
    rows = list(struct.iter_unpack('<QQq', sec.data()))
    out = {p: (t, a) for p, t, a in rows}
    assert len(out) == len(rows)
    return out


def placed(code, va, literal):
    return code[:14] + struct.pack('<i', literal - va - 18) + code[18:]


def build(tmp):
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '-Clto=thin',
                    '-Ccodegen-units=1', '-Crelocation-model=pie', '-Csave-temps',
                    '--out-dir', tmp, str(D / 'probe.rs')], check=True)
    objpath, = sorted(tmp.glob('probe.probe.*.rcgu.o'))
    obj = ELFFile(io.BytesIO(objpath.read_bytes()))
    pie = ELFFile(io.BytesIO((tmp / 'probe').read_bytes()))
    assert obj['e_type'] == 'ET_REL' and pie['e_type'] == 'ET_DYN'
    syms = pie.get_section_by_name('.symtab')
    root, = syms.get_symbol_by_name('DIAGNOSTICS')
    assert root['st_size'] == 14 * 16
    dyn = dynamic(pie)
    rels = {s['sh_info']: s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA'}

    def follow(rel, r, offset, kind=1, addend=0):
        assert (r['r_offset'], r['r_info_type'], r['r_addend']) == (offset, kind, addend)
        sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        return sym['st_shndx'], sym['st_value']

    refs = obj.get_section_by_name('.rela.data.rel.ro.DIAGNOSTICS')
    for i, r in enumerate(refs.iter_relocations()):
        slot = 16*i+8
        ti, off = follow(refs, r, slot)
        table = obj.get_section(ti)
        assert table.name.startswith('.data.rel.ro.') and off == 0 and table.data_size == 32
        method, = rels[ti].iter_relocations()
        ci, off = follow(rels[ti], method, 24)
        fn = obj.get_section(ci)
        assert off == 0 and fn.name.startswith('.text.') and fn.data_size == 25
        pc, = rels[ci].iter_relocations()
        li, start = follow(rels[ci], pc, 14, 2, -4)
        lit = obj.get_section(li)
        code = fn.data()
        n, = struct.unpack_from('<I', code, 19)
        word = lit.data()[start:start+n]
        assert lit.name.startswith('.rodata.') and len(word) == n
        assert '..expected..' + word.decode().split()[-1] + '$u20$as$u20$core..fmt..Display' in fn.name
        typ, va = dyn[root['st_value'] + slot]
        assert typ == 8
        linked = read(pie, '.data.rel.ro', va, 32)
        assert linked == table.data()
        symbol, = syms.get_symbol_by_name(fn.name[6:])
        addr = symbol['st_value']
        assert symbol['st_size'] == 25
        assert [(j, dyn[va+j]) for j in range(32) if va+j in dyn] == [(24, (8, addr))]
        body = read(pie, '.text', addr, 25)
        ptr = addr + 18 + struct.unpack_from('<i', body, 14)[0]
        assert body == placed(code, addr, ptr) and read(pie, '.rodata', ptr, n) == word
        yield word.decode(), (linked, code, va, addr, ptr)


with tempfile.TemporaryDirectory(dir='work') as tmp:
    models = dict(build(Path(tmp)))
assert len(models) == 14
prior = load(D.parent / 'RE-009-node115-abci-visitor-placement/records.json')
assert prior['target_sha256'] == SHA
methods = {r['start']: r for r in prior['records']}
with (D.parent / 'RE-009-node115-abci-vtable-census/tables.tsv').open() as f:
    tables = {int(r['va'], 16): int(r['methods'], 16) for r in csv.DictReader(f, delimiter='\t')
              if ',' not in r['methods'] and int(r['methods'], 16) in methods}
assert len(tables) == 84 and set(tables.values()) == set(methods)
dyn = dynamic(elf)
with open('work/index/node-115-fde.tsv') as f:
    fdes = {int(r['start_va'], 16): int(r['end_va'], 16)
            for r in csv.DictReader(f, delimiter='\t') if r['section'] == '.text'}
starts = sorted(fdes)
md = Cs(CS_ARCH_X86, CS_MODE_64)
text = elf.get_section_by_name('.text')
refs = {v: [] for v in tables}
for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', text.data()):
    pc = text['sh_addr'] + m.start()
    target = pc + 7 + struct.unpack_from('<i', m.string, m.end())[0]
    if target in tables:
        begin = starts[bisect.bisect_right(starts, pc)-1]
        assert begin <= pc and pc+7 <= fdes[begin]
        ins = list(md.disasm_lite(read(elf, '.text', begin, pc+7-begin), begin))
        assert ins[-1][:3] == (pc, 7, 'lea')
        refs[target].append([hex(begin), hex(pc)])
assert all(refs.values())

# Test raw data, exact dynamic fields and the full destination chain together.
def matches(expected, data, slots, body, literal):
    row = methods[expected]
    label = row['text']
    table, code, *_ = models[label]
    return (data == table and slots == [(24, (8, expected))]
            and body == placed(code, expected, row['destination']) and literal == label.encode())


out = bytearray()
records, candidates, controls = [], [], []
for va, addr in sorted(tables.items()):
    r = methods[addr]
    label = r['text']
    linked, code, pv, pa, pl = models[label]
    raw = read(elf, '.data.rel.ro', va, 32)
    fields = [(j, dyn[va+j]) for j in range(-7, 32) if va+j in dyn]
    assert fdes[addr] == addr+25
    body = read(elf, '.text', addr, 25)
    literal = read(elf, '.rodata', r['destination'], len(label))
    assert matches(addr, raw, fields, body, literal)
    assert not matches(addr, raw, [(24, (8, addr+1))], body, literal)
    assert not matches(addr, raw, [], body, literal)
    assert not matches(addr, raw[:16]+bytes(8)+raw[24:], fields, body, literal)
    assert not matches(addr, raw, fields, body[:-1]+bytes([body[-1]^1]), literal)
    assert not matches(addr, raw, fields, body, literal[:-1]+b'!')
    if va+32 in tables and tables[va+32] != addr:
        wrong = read(elf, '.data.rel.ro', va+32, 32)
        assert wrong == raw
        assert not matches(addr, wrong, [(24, dyn[va+56])], body, literal)
        controls.append([hex(va), hex(va+32), hex(dyn[va+56][1])])
    evidence = str(D/'records.json')
    candidates.append(dict(id=f'node115-abci-diagnostic-vtable-{va:x}', target='node115',
        component='abci', label=f'{label} diagnostic vtable ({va:#x})', section='.data.rel.ro',
        address=va, size=32, target_body_sha256=digest(raw),
        source=dict(path=str(D/'tables.bin'), encoding='binary', offset=len(out), length=32,
                    body_sha256=digest(linked)),
        source_kind='rustc 1.95.0 ThinLTO linked Display marker from node115-abci',
        boundary_basis='Complete 32-byte compiler section, linked fat pointer, #115 LEA and single RELATIVE formatter slot',
        evidence=evidence, relocations=dict(path=evidence, pointer=['tables', len(records), 'relocations'])))
    records.append(dict(va=hex(va), diagnostic=label, probe_chain=list(map(hex,(pv,pa,pl))),
        relocations=[dict(offset=24, width=8, kind=8, addend=addr)], method=hex(addr),
        literal=hex(r['destination']), body_hex=body.hex(), xrefs=refs[va]))
    out.extend(linked)
assert len(controls) == 4
result = dict(target_sha256=SHA, adjacent_rejections=controls, tables=records)
shard = dict(schema_version=1, windows=[], data_windows=candidates)
encode = lambda x: (json.dumps(x, indent=1)+'\n').encode()
for name, buf in [('records.json', encode(result)), ('candidates.json', encode(shard)), ('tables.bin', out)]:
    if sys.argv[1:] == ['--emit']:
        (D/name).write_bytes(buf)
    else:
        assert (D/name).read_bytes() == buf, name
print(SHA, 'linked table bytes', len(out), 'sha256', digest(out))
print('tables', len(records), 'methods', len(methods), 'diagnostics', len(models), 'LEAs', sum(map(len,refs.values())))
print('rejected per table: +1 pointer, deleted relocation, zero alignment, changed method tail, changed string')
print('adjacent identical bytes, wrong method rejected:', controls)

if '--check-registry' in sys.argv:
    ordered = sorted(tables)
    count = 0
    for path in [Path('research/data-windows.json'), *sorted(Path('research/data-windows').glob('*.json'))]:
        for row in load(path).get('data_windows', []):
            if row['target'] == 'node115':
                count += 1
                i = bisect.bisect_right(ordered, row['address']-32)
                assert i == len(ordered) or ordered[i] >= row['address']+row['size'], path
    print(count, 'existing #115 data rows, zero overlap')
