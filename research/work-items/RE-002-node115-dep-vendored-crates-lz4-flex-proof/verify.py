"""Offline x86-64 comparison. Run from the repository root with cached archives."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from, iter_unpack
from subprocess import check_output
import tarfile
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
CACHE = Path('work/lzproof').resolve()
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    '0.11.6': '373f5eceeeab7925e0c1098212f2fbc4d416adec9d35051a6ab251e824c1854a',
    '0.14.0': 'ecbdfe44b1bd960b68170b417450a628c43f7cf56bb3c5317e61cb230ee7f226',
}
PREFIX = b'/home/ubuntu/hl/code_Mainnet/z_vendor/lz4_flex/'
SINK, COUNT, SMALL, LARGE, LAST = 0x477e5c0, 0x477e7c0, 0x477e950, 0x477f040, 0x477f750
BODIES = {276: SINK, 1766: SMALL, 1798: LARGE, 362: LAST}
HELPERS = {'extend_from_slice_wild': SINK, 'count_same_bytes': COUNT,
           'handle_last_literals': LAST}
if not __debug__:
    raise RuntimeError('assertions required')
node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(node).hexdigest() == NODE
elf = ELFFile(BytesIO(node))
print('node115', NODE, 'capstone', cs.__version__)
sections = [elf.get_section_by_name(n) for n in ('.text', '.rodata', '.data.rel.ro')]


def read(va, n):
    for s in sections:
        i = va - s['sh_addr']
        if 0 <= i <= s['sh_size'] - n:
            j = s['sh_offset'] + i
            return node[j:j+n]
    raise ValueError(hex(va))


rela = {a: v for a, t, v in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
        if t == 8}
locations = {}
for a, ptr in rela.items():
    if node.startswith(PREFIX, ptr):
        length, line, col = unpack_from('<QII', read(a+8, 16))
        path = read(ptr, length)
        assert path.startswith(PREFIX)
        locations[a] = (path[len(PREFIX):].decode(), line, col)
print('location records', len(locations), 'distinct', len(set(locations.values())))
fde = {}
for row in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    a, b, _, _, rec, *_ = row.split()
    fde[int(a, 16)] = int(b, 16), int(rec, 16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a):
    end, rec = fde[a]
    eh = elf.get_section_by_name('.eh_frame')
    off = eh['sh_offset'] + rec - eh['sh_addr']
    delta, size = unpack_from('<iI', node, off+8)
    assert (rec+8+delta, size) == (a, end-a)
    ins = {x.address: x for x in md.disasm(read(a, size), a)}
    assert sum(x.size for x in ins.values()) == size
    for x in ins.values():
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.CS_OP_IMM:
            dest = x.operands[0].imm
            if a <= dest < end:
                assert dest in ins
    return ins


def check_call(raw, pc, slot, target):
    if raw[:2] != b'\xff\x15' or pc+6+unpack_from('<i', raw, 2)[0] != slot or rela[slot] != target:
        raise ValueError('wrong indirect call')


for start, cmp_pc, branch, big, lo, hi in [
    (0x2b7a290, 0x2b7a3d8, 0x2b7a3df, 0x2b7a514, 0x2b7a433, 0x2b7a562),
    (0x5ab5be0, 0x5ab5cc6, 0x5ab5cd2, 0x5ab5df1, 0x5ab5d26, 0x5ab5e3f),
]:
    ins = decode(start)
    assert ins[cmp_pc].mnemonic == 'cmp' and ins[cmp_pc].operands[1].imm == 65535
    assert ins[branch].mnemonic == 'jae' and ins[branch].operands[0].imm == big
    assert all(x.mnemonic == 'mov' for pc, x in ins.items() if cmp_pc < pc < branch)
    for entry, amount, pc, slot, target in [(branch+6, 8192, lo, 0x64e77a0, SMALL),
                                            (big, 16384, hi, 0x64e77a8, LARGE)]:
        assert ins[entry].mnemonic == 'mov' and ins[entry].operands[1].imm == amount
        check_call(ins[pc].bytes, pc, slot, target)
        print(f'{start:x} cmp@{cmp_pc:x} {amount} call@{pc:x} -> {slot:x} -> {target:x}')
bad = bytearray(read(lo, 6))
bad[2] ^= 8
try:
    check_call(bad, lo, 0x64e77a0, SMALL)
except ValueError:
    print('rejected changed call displacement', bad.hex())
else:
    raise AssertionError('accepted corrupt call')
decode(COUNT)
for start in BODIES.values():
    decode(start)
decoder = decode(0x477f8c0)
site = decoder[0x47802e3]
assert site.mnemonic == 'lea' and site.operands[1].mem.base == cs.x86.X86_REG_RIP
address = site.address + site.size + site.disp
assert locations[address] == ('src/block/decompress_safe.rs', 196, 31)
for pc, dest in [(0x47802ea, 0x478025c), (0x4780261, 0x478026f)]:
    assert decoder[pc].mnemonic == 'jmp' and decoder[pc].operands[0].imm == dest
check_call(decoder[0x4780273].bytes, 0x4780273, 0x64df520, 0x1681da0)
print('decoder 47802e3', hex(address), locations[address], '4780273 -> 64df520')

GOT = {'panic_bounds_check': 0x64df620, '5panic': 0x64df730,
       'slice_index_fail': 0x64df570, 'add_overflow': 0x64df520,
       'mul_overflow': 0x64df870, 'sub_overflow': 0x64df848, 'memcpy': 0x64df508}
dyn = elf.get_section_by_name('.dynsym')
assert any(a == GOT['memcpy'] and t & 0xffffffff == 6 and dyn.get_symbol(t >> 32).name == 'memcpy'
           for a, t, v in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))


def coordinate_match(source, raw):
    return source[1:] == unpack_from('<II', raw)


def build(v, work):
    archive = CACHE / (v+'.crate')
    assert sha256(archive.read_bytes()).hexdigest() == PINS[v]
    print(v, PINS[v])
    with tarfile.open(archive) as tar:
        tar.extractall(work, filter='data')
    root = 'lz4_flex-'+v
    flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib',
             '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16']
    features = ['std', 'safe-encode', 'safe-decode', 'checked-decode']
    if v == '0.14.0':
        features.append('alloc')
    check_output(flags + ['--crate-name=lz4_flex', root+'/src/lib.rs'] +
                 [f'--cfg=feature="{f}"' for f in features], cwd=work)
    check_output(flags + ['--extern=lz4_flex=liblz4_flex.rlib', ROOT/'probe.rs'], cwd=work)
    for lib in ('liblz4_flex.rlib', 'libprobe.rlib'):
        for member in check_output(['ar', 't', lib], cwd=work).decode().splitlines():
            if member.endswith('.o'):
                yield ELFFile(BytesIO(check_output(['ar', 'p', lib, member], cwd=work)))


def symbol(obj, r):
    return obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])


def location(obj, s):
    if s['sh_size'] != 24 or not s.name.startswith('.data.rel.ro'):
        return None
    rs = obj.get_section_by_name('.rela'+s.name)
    if not rs or rs.num_relocations() != 1:
        return None
    r = rs.get_relocation(0)
    if r['r_offset'] or r['r_info_type'] != 1:
        return None
    sym = symbol(obj, r)
    if not isinstance(sym['st_shndx'], int):
        return None
    pos = sym['st_value'] + r['r_addend']
    n, line, col = unpack_from('<QII', s.data(), 8)
    name = obj.get_section(sym['st_shndx']).data()[pos:pos+n]
    if b'lz4_flex-' in name and b'/src/' in name:
        return ('src/'+name.split(b'/src/')[-1].decode(), line, col)


def compare(obj, sec, a, slots):
    raw = sec.data()
    target = read(a, len(raw))
    assert len(raw) == fde[a][0]-a
    fixed = set(range(len(raw)))
    counts = Counter()
    edges = []
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        i, kind = r['r_offset'], r['r_info_type']
        assert r['r_addend'] == -4 and fixed.issuperset(range(i, i+4))
        fixed.difference_update(range(i, i+4))
        dest = a+i+4+unpack_from('<i', target, i)[0]
        sym = symbol(obj, r)
        if kind == 9:
            slots.setdefault(sym.name, set()).add(dest)
            counts['got'] += 1
        elif kind == 4:
            name = obj.get_section(sym['st_shndx']).name
            expected, = [addr for key, addr in HELPERS.items() if key in name]
            assert dest == expected
            counts['helper'] += 1
        else:
            assert kind == 2 and sym['st_value'] == 0
            data = obj.get_section(sym['st_shndx'])
            loc = location(obj, data)
            if loc:
                actual = locations[dest]
                raw_coord = read(dest+16, 8)
                match = actual[0] == loc[0] and coordinate_match(loc, raw_coord)
                counts['equal' if match else 'different'] += 1
                if match and dest == 0x6497150 and a == SMALL:
                    bad_coord = bytearray(raw_coord)
                    bad_coord[0] ^= 1
                    assert not coordinate_match(loc, bad_coord)
                    print('rejected changed line', raw_coord.hex(), '->', bad_coord.hex())
                edges.append(f'{i:x}>{dest:x}:{loc[0].split("/")[-1]}:{loc[1]},{loc[2]}')
            else:
                assert data.name.startswith('.rodata') and read(dest, data['sh_size']) == data.data()
                counts['literal'] += 1
    diffs = [i for i in sorted(fixed) if raw[i] != target[i]]
    print(f'{a:x} size={len(raw)} fixed={len(fixed)} diffs={diffs}', dict(counts))
    print('  source', *edges)
    assert not diffs
    return counts


print(check_output(['rustc', '+1.95.0', '-V']).decode().strip())
for version in PINS:
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        found, coords, got, total = set(), set(), {}, Counter()
        for obj in build(version, tmp):
            for s in obj.iter_sections():
                loc = location(obj, s)
                if loc:
                    coords.add(loc)
                if s.name.startswith('.text.') and any(k in s.name for k in
                        ('17compress_internal', 'handle_last_literals', 'extend_from_slice_wild')):
                    address = BODIES[s['sh_size']]
                    assert address not in found
                    found.add(address)
                    total.update(compare(obj, s, address, got))
        assert found == set(BODIES.values())
        print('total', dict(total))
        positive = version == '0.11.6'
        assert total == Counter({'equal' if positive else 'different': 58,
                                 'got': 59, 'literal': 5, 'helper': 9})
        assert len(got) == len(GOT)
        assert len(locations) == 51 and len(set(locations.values())) == 47
        assert len(set(locations.values()) & coords) == (47 if positive else 2)
        for sym, slots in sorted(got.items()):
            slot, = slots
            expected_slot, = [v for k, v in GOT.items() if sym.endswith(k)]
            assert slot == expected_slot
            print(sym[-32:], hex(slot), 'GLOB_DAT' if sym == 'memcpy' else hex(rela[slot]))
        for path in sorted({l[0] for l in locations.values()}):
            expected = {l for l in locations.values() if l[0] == path}
            print(path, len(expected & coords), '/', len(expected), 'missing',
                  sorted((l, c) for _, l, c in expected-coords))
