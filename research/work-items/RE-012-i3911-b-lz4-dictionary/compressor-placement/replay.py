"""RE-012 #3911. Static placement of the two TCP encoders and their sink/tail."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import json
import tarfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
PROBE = HERE.parents[1] / 'RE-002-node115-dep-vendored-crates-lz4-flex-proof/probe.rs'
ARCHIVE = Path('work/lzproof/0.11.6.crate')
NODE = Path('artifacts/node/115/hl-node').read_bytes()
digest = lambda b: sha256(b).hexdigest()
assert digest(NODE) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert digest(ARCHIVE.read_bytes()) == '373f5eceeeab7925e0c1098212f2fbc4d416adec9d35051a6ab251e824c1854a'
print('RE-012 #3911 node115', digest(NODE), 'archive', digest(ARCHIVE.read_bytes()))
print('probe', digest(PROBE.read_bytes()), 'pyelftools', elftools.__version__, 'capstone', capstone.__version__)
print(check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
elf = ELFFile(BytesIO(NODE))
section = elf.get_section_by_name
text = section('.text')
ro = section('.rodata')
const = ro.data()
dyn = section('.dynsym')
relative = {}
for a, t, v in iter_unpack('<QQq', section('.rela.dyn').data()):
    if t == 8:
        relative[a] = v
    elif t & 0xffffffff == 6 and dyn.get_symbol(t >> 32).name == 'memcpy':
        memcpy = a

# Role bindings from the location proof, conditional on the recorded helper layout.
roles = {'panic_bounds_check': 0x1680cbf, '5panic': 0x1680e60,
         'slice_index_fail': 0x16817e0, 'panic_const_add_overflow': 0x1681da0,
         'panic_const_mul_overflow': 0x1681dc0, 'panic_const_sub_overflow': 0x1681e40}
slots = {'memcpy': memcpy}
got = section('.got')
for key, dest in roles.items():
    slots[key], = [a for a, v in relative.items() if v == dest and
                   got['sh_addr'] <= a < got['sh_addr'] + got['sh_size']]
print('slots', {k: hex(v) for k, v in slots.items()})
helpers = {'extend_from_slice_wild': 0x477e5c0, 'count_same_bytes': 0x477e7c0,
           'handle_last_literals': 0x477f750}
sizes = {276: 0x477e5c0, 1766: 0x477e950, 1798: 0x477f040, 362: 0x477f750}
header = section('.eh_frame_hdr')
base = header['sh_addr']
assert header.data()[:4] == bytes.fromhex('011b033b')
fde = {base+a: base+r for a, r in iter_unpack('<ii', header.data()[12:])}
for size, a in list(sizes.items()) + [(385, 0x477e7c0)]:
    rec = fde[a]
    eh = section('.eh_frame')
    delta, n = unpack_from('<iI', NODE, rec-eh['sh_addr']+eh['sh_offset']+8)
    assert (rec+8+delta, n) == (a, size)
    print('FDE', hex(rec), hex(a), hex(a+n))

def code(a, n):
    i = a - text['sh_addr']
    assert 0 <= i <= text['sh_size']-n
    i += text['sh_offset']
    return NODE[i:i+n]

for pc, expected in [(0x2b7a433, 1766), (0x2b7a562, 1798), (0x5ab5d26, 1766), (0x5ab5e3f, 1798)]:
    raw = code(pc, 6)
    slot = pc+6+unpack_from('<i', raw, 2)[0]
    assert raw[:2] == b'\xff\x15' and relative[slot] == sizes[expected]
    print('call', hex(pc), raw.hex(), hex(slot), hex(relative[slot]))

def coordinates():
    records = {}
    data = section('.data.rel.ro')
    for a, v in relative.items():
        if not data['sh_addr'] <= a <= data['sh_addr'] + data['sh_size'] - 24:
            continue
        p = v-ro['sh_addr']
        if not 0 <= p < len(const):
            continue
        length, line, col = unpack_from('<QII', NODE, a-data['sh_addr']+data['sh_offset']+8)
        if length > 256:
            continue
        name = const[p:p+length]
        if b'/lz4_flex/src/' in name:
            key = (name.split(b'/src/')[-1].decode(), line, col)
            records.setdefault(key, []).append(a)
    return records

locations = coordinates()
# Choose the duplicate closest to the cluster of uniquely placed source records.
anchors = sorted(v[0] for v in locations.values() if len(v) == 1)
center = anchors[len(anchors)//2]
print('location median', hex(center))

def resolve(obj, r):
    symtab = obj.get_section_by_name('.symtab')
    sym = symtab.get_symbol(r['r_info_sym'])
    kind = r['r_info_type']
    assert r['r_addend'] == -4 and sym['st_value'] == 0
    if kind == 9:
        key, = [k for k in slots if sym.name.endswith(k)]
        return key, slots[key], []
    data = obj.get_section(sym['st_shndx'])
    if kind == 4:
        key, = [k for k in helpers if k in data.name]
        return key, helpers[key], []
    assert kind == 2
    if data.name.startswith('.rodata'):
        literal = data.data()
        assert const.count(literal) == 1
        return literal.decode(), ro['sh_addr']+const.index(literal), []
    assert data['sh_size'] == 24
    ptr, = obj.get_section_by_name('.rela'+data.name).iter_relocations()
    assert ptr['r_offset'] == 0 and ptr['r_info_type'] == 1
    path = symtab.get_symbol(ptr['r_info_sym'])
    pos = ptr['r_addend'] + path['st_value']
    length, line, col = unpack_from('<QII', data.data(), 8)
    name = obj.get_section(path['st_shndx']).data()[pos:pos+length]
    assert b'lz4_flex-0.11.6/src/' in name
    key = (name.split(b'/src/')[-1].decode(), line, col)
    hits = sorted(locations[key], key=lambda v: abs(v-center))
    return key, hits[0], hits[1:]

def build():
    result = {}
    with TemporaryDirectory(dir='work') as tmp:
        with tarfile.open(ARCHIVE) as archive:
            archive.extractall(tmp, filter='data')
        flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib',
                 '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16']
        check_output(flags + ['--crate-name=lz4_flex', 'lz4_flex-0.11.6/src/lib.rs'] +
                     ['--cfg=feature="'+f+'"' for f in ('std','safe-encode','safe-decode','checked-decode')], cwd=tmp)
        check_output(flags + ['--extern=lz4_flex=liblz4_flex.rlib', PROBE], cwd=tmp)
        for lib in ('liblz4_flex.rlib', 'libprobe.rlib'):
            for member in check_output(['ar','t',lib], cwd=tmp, text=True).splitlines():
                if not member.endswith('.o'):
                    continue
                obj = ELFFile(BytesIO(check_output(['ar','p',lib,member], cwd=tmp)))
                for s in obj.iter_sections():
                    if not s.name.startswith('.text.') or s['sh_size'] not in sizes:
                        continue
                    a = sizes[s['sh_size']]
                    assert a not in result
                    rows = [(r['r_offset'], r['r_info_type'], *resolve(obj, r))
                            for r in obj.get_section_by_name('.rela'+s.name).iter_relocations()]
                    result[a] = (s.name, s.data(), rows)
    assert set(result) == set(sizes.values())
    return result

bodies = build()
assert bodies == build()
print('independent builds agree')
placed = bytearray()
records = []
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for a, (name, raw, rows) in sorted(bodies.items()):
    out = bytearray(raw)
    used = set()
    for offset, kind, key, dest, others in rows:
        assert not used.intersection(range(offset, offset+4))
        assert raw[offset:offset+4] == bytes(4)
        used.update(range(offset, offset+4))
        out[offset:offset+4] = pack('<i', dest-4-a-offset)
    target = code(a, len(out))
    assert out == target, (hex(a), [i for i, (x,y) in enumerate(zip(out,target)) if x!=y])
    ins = list(md.disasm(out, a))
    assert sum(x.size for x in ins) == len(out)
    rejected = 0
    for offset, kind, key, dest, others in rows:
        for wrong in [dest+1, *others]:
            corrupt = out.copy()
            corrupt[offset:offset+4] = pack('<i', wrong-4-a-offset)
            assert corrupt != target
            rejected += 1
    for i in range(len(out)):
        corrupt = out.copy()
        corrupt[i] ^= 1
        assert corrupt != target
    before = sum(x==y for x,y in zip(raw,target))
    print(hex(a), 'before', before, 'after', len(out), 'fields', len(rows),
          'rejected destinations', rejected, 'bit flips', len(out), digest(out))
    records.append(dict(start=hex(a), section=name, offset=len(placed), size=len(out),
                        instructions=len(ins), raw=raw.hex(), before=before, after=len(out),
                        sha256=digest(out), fields=rows, rejected_destinations=rejected))
    placed.extend(out)
assert len(placed) == 4202 and sum(len(x['fields']) for x in records) == 131
print('total', sum(x['before'] for x in records), '->', len(placed), 'mask=none', digest(placed))
Path('work/lzproof/placed.bin').write_bytes(placed)
Path('work/lzproof/records.json').write_text(json.dumps(records, indent=2)+'\n', encoding="utf-8")
