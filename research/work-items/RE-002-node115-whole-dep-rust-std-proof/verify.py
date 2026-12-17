"""Offline libstd exception ownership replay. Run from the project root."""
import csv
import io
import json
import struct
import subprocess
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LIB = '2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95'
if not __debug__:
    raise RuntimeError("assertions required")


def run(*args):
    return subprocess.check_output(args).decode().strip()


def relative(data, pos):
    return pos + struct.unpack_from('<i', data, pos)[0]


def unwind_route(code, va, field):
    dest = va + relative(code, field) + 4
    i = dest - plt['sh_addr']
    return (code[field-1] == 0xe8 and 0 <= i <= len(stubs)-6
            and stubs[i:i+2] == b'\xff\x25'
            and plt['sh_addr'] + relative(stubs, i+2) + 4 == slot)


def record(data, pos):
    size, = struct.unpack_from('<I', data, pos)
    return data[pos:pos+4+size]


def frame_signature(data, f):
    cie = f+4 - struct.unpack_from('<I', data, f+4)[0]
    c = record(data, cie)
    assert c[8:14] == b'\x01zPLR\0' and c[18] == 0x9b and c[23:25] == b'\x1b\x1b'
    assert data[f+16] == 4
    return c[:19]+c[23:], record(data, f)[21:]


node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(node).hexdigest() == NODE
elf = ELFFile(io.BytesIO(node))
provenance = json.loads((HERE.parent/'RE-002-build-provenance/provenance-115.json').read_text())
inventory = json.loads((HERE.parent/'RE-002-node115-vendor-inventory/inventory.json').read_text())
assert inventory['target']['sha256'] == NODE
for fact in provenance['facts']:
    if fact['key'] == 'crate.std_dep':
        dep = fact['value']
        prefix = f"/rust/deps/{dep['name']}-{dep['version']}/"
        count = node.count(prefix.encode())
        assert count == fact['evidence']['occurrences']
        print(prefix, count)
for vendor in inventory['vendored']:
    if vendor['crate'] == 'hashbrown':
        prefix = f"z_vendor/{vendor['directory']}/"
        assert prefix.encode() in node
        print(prefix, node.count(prefix.encode()))

lib = Path(run('rustc', '+1.95.0', '--print', 'target-libdir'))/'libstd-d1237ef7159db0a2.rlib'
assert sha256(lib.read_bytes()).hexdigest() == LIB
member, = [x for x in run('ar', 't', lib).splitlines() if x.endswith('.o')]
obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
sections = list(obj.iter_sections())
symbols = obj.get_section_by_name('.symtab')
relas = {s['sh_info']: s for s in sections if s['sh_type'] == 'SHT_RELA'}
eh = obj.get_section_by_name('.eh_frame').data()
refs = {}
for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations():
    sym = symbols.get_symbol(r['r_info_sym'])
    if r['r_info_type'] == 2 and not r['r_addend'] and not sym['st_value']:
        refs[r['r_offset']] = sym['st_shndx']

personality, = obj.get_section_by_name('.rela.data.DW.ref.rust_eh_personality').iter_relocations()
assert personality['r_info_type'] == 1 and personality['r_offset'] == personality['r_addend'] == 0
assert symbols.get_symbol(personality['r_info_sym']).name == 'rust_eh_personality'
assert sections[refs[0x848f]].name == '.data.DW.ref.rust_eh_personality'
assert sum(s.name.startswith('.gcc_except_table.') for s in sections) == 255

plt = elf.get_section_by_name('.plt')
stubs = plt.data()
dyn = elf.get_section_by_name('.dynsym')
slot, = [r['r_offset'] for r in elf.get_section_by_name('.rela.plt').iter_relocations()
         if r['r_info_type'] == 7 and dyn.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
assert slot == 0x64ee178
text = elf.get_section_by_name('.text')
bias = text['sh_offset'] - text['sh_addr']
for name in ('.eh_frame', '.gcc_except_table'):
    sec = elf.get_section_by_name(name)
    assert sec['sh_addr'] == sec['sh_offset']
sizes = {}
by_size = defaultdict(list)
with open('work/index/node-115-fde.tsv') as stream:
    for row in csv.DictReader(stream, delimiter='\t'):
        sizes[int(row['start_va'], 16)] = int(row['size'])
        if row['lsda_va'] and row['section'] == '.text':
            by_size[int(row['size'])].append(tuple(int(row[k], 16) for k in
                ('start_va', 'fde_va', 'lsda_va')))

old = json.loads((HERE.parent/'RE-002-node115-std-census/census.json').read_text())
prior = {r['start']: r['symbol'] for r in old['records'] if r['dependency'] == 'rust-std'}


tables = sorted(l for group in by_size.values() for _, _, l in group)
next_table = dict(zip(tables, tables[1:]))


def pads(table, size):
    stream = io.BytesIO(table)

    def uleb():
        value = shift = 0
        while True:
            b = stream.read(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    assert stream.read(1) == b'\xff'
    kind = stream.read(1)[0]
    if kind != 255:
        assert kind == 0x9b
        uleb()
    assert uleb() == 1
    end = uleb() + stream.tell()
    result = set()
    while stream.tell() < end:
        start, length, landing, action = (uleb() for _ in range(4))
        assert start + length <= size and landing < size
        if landing:
            result.add(landing)
    assert stream.tell() == end
    return result


def reachable(insns, starts):
    todo = list(starts)
    seen = set()
    while todo:
        a = todo.pop()
        if a in seen or a not in insns:
            continue
        seen.add(a)
        n, m, op = insns[a]
        if m.startswith('j') and op.startswith('0x'):
            todo.append(int(op, 16))
        if m not in ('jmp', 'ret', 'ud2', 'int3'):
            todo.append(a+n)
    return seen


# R_X86_64_RELATIVE pointers in the PIE, before adding the load base.
dynamic = {r['r_offset']: r['r_addend'] for r in
           elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
ro = elf.get_section_by_name('.data.rel.ro')


def adapter(ti, va, target):
    field, = [r for r in relas[ti].iter_relocations() if r['r_offset'] == 0x24]
    assert field['r_info_type'] == 2 and field['r_addend'] == -4
    vi = symbols.get_symbol(field['r_info_sym'])['st_shndx']
    vt = va + relative(target, 0x24) + 4
    raw = sections[vi].data()
    pos = vt - ro['sh_addr'] + ro['sh_offset']
    assert len(raw) == 48 and raw[8:24] == node[pos+8:pos+24]
    methods = []
    assert target[0x21:0x24] in (bytes.fromhex('488d15'), bytes.fromhex('488d35'))
    for r in relas[vi].iter_relocations():
        assert r['r_info_type'] == 1 and r['r_addend'] == 0
        mi = symbols.get_symbol(r['r_info_sym'])['st_shndx']
        addr = dynamic[vt+r['r_offset']]
        body = sections[mi].data()
        if sizes[addr] != len(body):
            print('reject', hex(va), hex(vt), hex(addr), 'target/object sizes', sizes[addr], len(body))
            return None
        mask = set()
        if mi in relas:
            for fix in relas[mi].iter_relocations():
                assert fix['r_info_type'] in (2, 4, 9)
                mask.update(range(fix['r_offset'], fix['r_offset']+4))
        actual = node[addr+bias:addr+bias+len(body)]
        if any(x != y and i not in mask for i, (x, y) in enumerate(zip(body, actual))):
            return None
        methods.append(hex(addr))
    assert len(methods) == 4
    return ','.join([hex(vt)] + methods)


md = Cs(CS_ARCH_X86, CS_MODE_64)
stats = Counter()
rows = []
for off, idx in refs.items():
    ls = sections[idx]
    if not ls.name.startswith('.gcc_except_table.'):
        continue
    stats['object_tables'] += 1
    ti = refs[off-9]
    code = sections[ti].data()
    size = len(code)
    table = ls.data()
    assert idx not in relas and sections[ti].name.startswith('.text.')
    assert struct.unpack_from('<I', eh, off-5)[0] == size
    hits = [(va, f, l) for va, f, l in by_size[size] if node[l:l+len(table)] == table]
    if not hits:
        stats['no_size_table'] += 1
        continue
    fields = set()
    resume = []
    for r in relas[ti].iter_relocations():
        p = r['r_offset']
        assert r['r_info_type'] in (2, 4, 9, 19, 20, 21)
        fields.update(range(p, p+4))
        if symbols.get_symbol(r['r_info_sym']).name == '_Unwind_Resume':
            assert r['r_info_type'] == 4 and r['r_addend'] == -4
            resume.append(p)
    for va, f, l in hits:
        target = node[va+bias:va+bias+size]
        if any(x != y and i not in fields for i, (x, y) in enumerate(zip(code, target))):
            stats['rejected_code_pairs'] += 1
            continue
        gap = next_table[l] - l - len(table)
        assert gap >= 0
        if gap:
            print('unassigned after object span', hex(va), gap)
        assert relative(node, f+8) == va and relative(node, f+17) == l
        assert struct.unpack_from('<I', node, f+12)[0] == size
        source_fde = off-17
        assert source_fde+4 - struct.unpack_from('<I', eh, source_fde+4)[0] + 19 == 0x848f
        assert frame_signature(node, f) == frame_signature(eh, off-17)
        cie = f+4 - struct.unpack_from('<I', node, f+4)[0]
        assert cie == 0x103d604 and relative(node, cie+19) == 0x64efa28
        assert dynamic[relative(node, cie+19)] == 0x5cad7b0
        insns = {a: (n, m, op) for a, n, m, op in md.disasm_lite(target, va)}
        landings = pads(table, size)
        assert all(va+x in insns for x in landings)
        path = reachable(insns, [va+x for x in landings])
        for p in resume:
            assert va+p-1 in path and insns[va+p-1][1] == 'call'
            assert va + relative(target, p) + 4 == 0x63f0a50
            assert unwind_route(target, va, p)
            bad = bytearray(target)
            bad[p] ^= 1
            assert not unwind_route(bad, va, p)
        symbol = ls.name.split('.', 2)[2]
        assert va not in prior or prior[va] == symbol
        vt = '-'
        if va in (0x5caca20, 0x5cad560):
            vt = adapter(ti, va, target)
            if not vt:
                stats['rejected_vtable_pairs'] += 1
                continue
        rows.append((va, f, l, size, len(table), len(fields), ",".join(hex(x-1) for x in resume) or "-",
                     ','.join(map(hex, sorted(landings))), vt, symbol))

unique = {}
for row in sorted(rows):
    va, f, l, size, length, mask, call, landing, vt, symbol = row
    if va in unique:
        assert unique[va][:-1] == row[:-1]
        stats['extra_aliases'] += 1
        continue
    unique[va] = row
    count = 0 if call == "-" else len(call.split(","))
    stats.update(fdes=1, code=size, tables=length, masked=mask, calls=count,
                 corrupt_rejected=count, census=int(va in prior), pads=len(landing.split(',')))
assert len({row[2] for row in unique.values()}) == len(unique)
assert unique[0x5cad7b0][-1] == 'rust_eh_personality'
assert len(unique) == 41 and stats['object_tables'] == 255
print(NODE, LIB, member)
print(json.dumps(stats, sort_keys=True))
print('start fde lsda code_bytes lsda_bytes masked_bytes resume_offset pads vtable_and_methods symbol')
for row in sorted(rows):
    print(*(hex(x) for x in row[:3]), *row[3:])
