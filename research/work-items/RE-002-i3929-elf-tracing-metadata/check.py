"""RE-002 RR04. Compare unplaced tracing objects and #115 data cycles."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError('requires assertions')

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = Path(sys.argv[1])
node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(node).hexdigest() == SHA
secs = {s['name']: s for s in sections(node)}
ends = {f['start']: f['end'] for f in fde_extents(node)[1]}


def inside(name, a, n=1):
    s = secs[name]
    return s['address'] <= a and a + n <= s['address'] + s['size']


def read(name, a, n):
    assert inside(name, a, n), (name, hex(a), n)
    i = secs[name]['offset'] + a - secs[name]['address']
    return node[i:i+n]


def word(data, i):
    return struct.unpack_from('<Q', data, i)[0]


rela = secs['.rela.dyn']
entries = list(struct.iter_unpack('<QQq', read('.rela.dyn', rela['address'], rela['size'])))
ptr = {s: t for s, k, t in entries if k == 8}
ext = {s for s, k, t in entries if k & 0xffffffff == 1}
DR = '.data.rel.ro'
sites = {s: t for s, t in ptr.items() if inside(DR, s) and inside('.data', t)}
# Repeat RR04's ordered classification, independently of the metadata layout.
tables = {s for s, t in ptr.items() if inside(DR, s) and inside(DR, t)
          and t not in ext and t-8 not in ext and ptr.get(t) not in ends
          and ptr.get(t+24) not in ends and inside('.rodata', ptr.get(t, 0))}
assert len(sites) == len(set(sites.values())) == 571
assert {s-16 for s in sites if s-16 in ptr} == tables and len(tables) == 552


def target_record(section, a, n):
    assert a % 8 == 0
    return read(section, a, n), {i: ptr[a+i] for i in range(0, n, 8) if a+i in ptr}


def decode(meta, record, literal):
    """Compare raw bytes AND resolved contents. Retain addresses separately."""
    m, rel = record(DR, meta, 120)
    count = word(m, 56)
    assert count <= 7 and set(rel) == {16, 32, 64, 72, 80, 96} | ({48} if count else set())
    assert word(m, 0) <= 4 and word(m, 8) & 0xffffffff == 1 and word(m, 112) in (1, 2)
    c, back = record('.data', rel[64], 24)
    assert back == {0: meta} and c == bytes(16) + b'\xff' + bytes(7)
    v, methods = record(DR, rel[72], 48)
    assert set(methods) == {24, 32, 40} and v == struct.pack('<6Q', 0, 24, 8, 0, 0, 0)
    assert all(word(m, i) == 0 for i in rel)
    if count:
        names, refs = record(DR, rel[48], 16*count)
        assert set(refs) == set(range(0, len(names), 16))
    else:
        assert word(m, 48) == 8
        names, refs = b'', {}

    assert all(word(names, i) == 0 for i in refs)

    def strings(raw, pointers, offsets):
        return tuple(literal(pointers[i], word(raw, i+8)).decode() for i in offsets)

    labels = strings(m, rel, [16, 32, 80, 96])
    fields = strings(names, refs, sorted(refs))
    if word(m, 112) == 1:
        assert labels[0] == f'event {labels[3]}:{word(m, 8) >> 32}'
    return (m, c, v, names, labels, fields), rel, methods


def source(path):
    """Use section indices as object-local identities. No link addresses."""
    elf = ELFFile(BytesIO(path.read_bytes()))
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
    sec = list(elf.iter_sections())
    sym = list(elf.get_section_by_name('.symtab').iter_symbols())
    fix = {s['sh_info']: s for s in sec if s['sh_type'] == 'SHT_RELA'}

    def record(kind, idx, size):
        section = sec[idx]
        assert section.name.startswith(kind + '.') and section['sh_size'] == size
        pointers = {}
        for f in fix[idx].iter_relocations():
            i = f['r_offset']
            dest = sym[f['r_info_sym']]
            assert f['r_info_type'] == 1 and i not in pointers
            offset = f['r_addend'] + dest['st_value']
            target = dest['st_shndx']
            if isinstance(target, int) and sec[target].name.startswith('.rodata'):
                pointers[i] = (target, offset)
            else:
                assert offset == 0
                pointers[i] = dest.name if target == 'SHN_UNDEF' else target
        return section.data(), pointers

    def literal(pointer, n):
        idx, off = pointer
        assert 0 <= off and off+n <= sec[idx]['sh_size']
        return sec[idx].data()[off:off+n]

    keys = defaultdict(list)
    vtables = set()
    for idx, section in enumerate(sec):
        if section.name.startswith(DR + '.') and '__CALLSITE4META' in section.name:
            key, rel, methods = decode(idx, record, literal)
            keys[key].append(section.name.split('META17h')[-1])
            vtables.add(tuple(methods[i] for i in (24, 32, 40)))
    assert len(vtables) == 1
    interest, metadata, type_id = vtables.pop()
    assert 'DefaultCallsite' in interest and '12set_interest' in interest
    assert 'DefaultCallsite' in sec[metadata].name and '8metadata' in sec[metadata].name
    assert 'Callsite15private_type_id' in sec[type_id].name
    assert metadata not in fix
    f, = fix[type_id].iter_relocations()
    assert (f['r_info_type'], f['r_offset'], f['r_addend']) == (2, 6, -4)
    pool = sym[f['r_info_sym']]
    const = sec[pool['st_shndx']].data()[pool['st_value']:pool['st_value']+16]
    assert len(const) == 16
    return keys, (interest, sec[metadata].data(), sec[type_id].data(), const)


def target_literal(a, n):
    return read('.rodata', a, n)


results = {}
for s, c in sorted(sites.items()):
    meta = s-64
    key, rel, methods = decode(meta, target_record, target_literal)
    assert rel[64] == c
    results[meta] = key, rel, methods


def set_interest(name):
    archive, = sorted(ROOT.glob('h2/release/deps/libtracing_core-*.rlib'))
    bodies = []
    for member in subprocess.check_output(['ar', 't', archive], text=True).splitlines():
        if member.endswith('.o'):
            obj = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', archive, member])))
            section = obj.get_section_by_name('.text.' + name)
            if section:
                assert not obj.get_section_by_name('.rela.text.' + name)
                bodies.append(section.data())
    body, = bodies
    return body


def body(a, size):
    assert ends[a] == a + size
    return read('.text', a, size)


def type_pool(code, a, expected):
    assert code[:6] == expected[:6] and code[10:] == expected[10:]
    disp, = struct.unpack_from('<i', code, 6)
    return a+10+disp


print('node115', SHA)
compiled = {}
method_sets = set()
objects = sorted(ROOT.glob('*/release/deps/*-????????????????.o'))
assert len(objects) == 5
for obj in objects:
    keys, methods = source(obj)
    method_sets.add(methods)
    assert compiled.keys().isdisjoint(keys)
    compiled.update(keys)
    print(obj.name, sha256(obj.read_bytes()).hexdigest(), 'sites', sum(map(len, keys.values())))
(interest, getter, private, const), = method_sets
setter = set_interest(interest)
print('compiled methods', setter.hex(), getter.hex(), private.hex(), 'TypeId', const.hex())

print('vtable setter getter private_type_id raw_private_code constant')
vtables = {rel[72]: methods for _, rel, methods in results.values()}
assert len(vtables) == 38
for v, methods in sorted(vtables.items()):
    a, b, c = (methods[i] for i in (24, 32, 40))
    assert body(a, len(setter)) == setter and body(b, len(getter)) == getter
    code = body(c, len(private))
    pool = type_pool(code, c, private)
    assert a == 0x5d002e0 and pool == 0x453670
    print(*(hex(x) for x in (v, a, b, c)), code.hex(), hex(pool))
observed = target_literal(pool, 16)
print('target TypeId', observed.hex(), 'equal', observed == const)
assert observed != const

# Verify RIP-relative loads in the h2 decode_frame caller.
for site, prefix, dest in [(0x1785625, '488b05', 0x64f0bf8), (0x17856dd, '0fb605', 0x64f0c98),
                           (0x17856f9, '488b3d', 0x64f0c88)]:
    ins = read('.text', site, 7)
    assert 0x17855e0 <= site < site+7 <= ends[0x17855e0]
    assert ins[:3].hex() == prefix and site+7+struct.unpack_from('<i', ins, 3)[0] == dest
    call = dest-16 if site == 0x17856dd else dest
    assert sites[ptr[call]+64] == call
    print('xref', hex(site), ins.hex(), hex(dest), 'metadata', hex(ptr[call]))

counts = Counter(key for key, _, _ in results.values())
totals = Counter()
matched = set()
print('meta callsite vtable fields count kind level source_META_hash_candidates file:line')
for meta, (key, rel, methods) in results.items():
    m, c, v, names, labels, fields = key
    path = labels[3]
    group = path.split('/src/')[0].split('/')[-1]
    totals[group, 'all'] += 1
    if key in compiled:
        assert counts[key] <= len(compiled[key])
        matched.add(meta)
        totals[group, 'equal'] += 1
    print(hex(meta), hex(rel[64]), hex(rel[72]), hex(rel.get(48, 8)), len(fields),
          word(m, 112), word(m, 0), ','.join(compiled.get(key, ['-'])),
          path.split('z_vendor/')[-1] + ':' + str(word(m, 8) >> 32))
for g in sorted({g for g, _ in totals}):
    print(g, totals[g, 'equal'], '/', totals[g, 'all'])
assert len(matched) == 551
print('matched metadata+callsite', len(matched), 'raw bytes', 144*len(matched))
print('duplicate groups', sum(n > 1 for n in counts.values()), 'distinct matches',
      len(compiled.keys() & counts.keys()))

# Count each physical cell once, even when shared with an unmatched row.
for scope in (set(results), matched):
    spans = {}
    slots = set()
    literals = set()
    for meta in scope:
        key, rel, _ = results[meta]
        for section, a, n in [(DR, meta, 120), ('.data', rel[64], 24), (DR, rel[72], 48),
                              (DR, rel.get(48), len(key[3]))]:
            if not n:
                continue
            assert spans.setdefault(a, n) == n
            for i, dest in target_record(section, a, n)[1].items():
                slots.add(a+i)
                if inside('.rodata', dest):
                    literals.update(range(dest, dest+word(read(section, a, n), i+8)))
    assert all(a+spans[a] <= b for a, b in zip(sorted(spans), sorted(spans)[1:]))
    occupied = {i for a, n in spans.items() for i in range(a, a+n)}
    assert [(s, k) for s, k, _ in sorted(entries) if s in occupied] == [(s, 8) for s in sorted(slots)]
    print('scope', len(scope), 'field arrays', len({results[a][1][48] for a in scope if a+48 in tables}),
          'vtables', len({results[a][1][72] for a in scope}),
          'bytes', sum(spans.values()), 'nonpointer', sum(spans.values())-8*len(slots),
          'RELA', len(slots), 'rodata union', len(literals))

# Mutate copies only. Check both structural validation and content comparison.
def reject(meta, addr, offset, redirect=None):
    def altered(section, a, n):
        raw, edges = target_record(section, a, n)
        if addr == a:
            if redirect is None:
                raw = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]
            else:
                edges[offset] = redirect
        return raw, edges
    try:
        key, _, _ = decode(meta, altered, target_literal)
    except AssertionError:
        return
    assert key not in compiled


m = 0x64133d8
reject(m, m, 12)                       # span line
reject(m, ptr[m+64], 0, m+8)           # reverse pointer
reject(m, ptr[m+64], 16)               # interest
reject(m, ptr[m+72], 8)                # object size
reject(m, ptr[m+48], 0, ptr[m+80])     # field points to module
assert {len(k[5]) for k, _, _ in results.values()} == set(range(8))
print('controls pass: 5 mutations, field counts 0..7')
