"""Static comparison of both compiler sections and the final call edge."""
from pathlib import Path
import hashlib
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records


def check(condition):
    if not condition:
        raise ValueError("joint comparison failed")


def sha(data):
    return hashlib.sha256(data).hexdigest()


target = Path('artifacts/node/115/hl-node')
data = target.read_bytes()
check(sha(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
print('target', sha(data))
_, records = eh_frame_records(data, sections(data))
elf = ELFFile(target.open('rb'))
root = Path('work/member_joint')
a, b = [next(sorted((root / i).glob('probe.probe.*.rcgu.o'))) for i in ('a', 'b')]
check(a.read_bytes() == b.read_bytes())
print('identical objects', sha(a.read_bytes()))
obj = ELFFile(a.open('rb'))
exe = ELFFile((a.parent / 'probe').open('rb'))
iters = [s for s in obj.iter_sections() if s.name.startswith('.text._ZN108_') and
         'btree..map..Iter' in s.name and '4next17' in s.name]
iterator, = iters
count = obj.get_section_by_name('.text.member_count')
caller, helper = 0x2738a80, 0x2387b20


def read(image, va, n):
    off, = image.address_offsets(va, n)
    image.stream.seek(off)
    return image.stream.read(n)


def rel32(body, va, off):
    return va + off + 4 + int.from_bytes(body[off:off+4], 'little', signed=True)


def compare(sec, base, size, pins):
    check(sum(r['start'] == base and r['end'] == base+size for r in records) == 1)
    raw = sec.data()
    truth = read(elf, base, size)
    print('FDE', hex(base), hex(base+size), sec.name)
    print('target', sha(truth), truth.hex())
    print('object', sha(raw), raw.hex())
    check(len(raw) == size)
    rel = obj.get_section_by_name('.rela'+sec.name)
    table = obj.get_section(rel['sh_link'])
    check(rel.num_relocations() == len(pins))
    fields = set()
    for r, (off, kind, label, dst) in zip(rel.iter_relocations(), pins):
        sym = table.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        check(label in name and (r['r_offset'], r['r_info_type'], r['r_addend']) == (off, kind, -4))
        check(raw[off:off+4] == bytes(4) and rel32(truth, base, off) == dst)
        print(hex(off), kind, name, hex(dst))
        if kind == 4:
            check(obj.get_section(sym['st_shndx']).name == iterator.name and sym['st_value'] == 0)
        fields.update(range(off, off+4))
    check({i for i in range(size) if raw[i] != truth[i]} == fields)
    print('raw equal', size-len(fields), '/', size)
    symbol, = exe.get_section_by_name('.symtab').get_symbol_by_name(sec.name[6:])
    check(symbol['st_size'] == size)
    va = symbol['st_value']
    linked = read(exe, va, size)
    check(all(linked[i] == truth[i] for i in range(size) if i not in fields))
    print('local link', hex(va), linked.hex())
    return va, linked


cv, code = compare(count, caller, 511, [
    (135,9,'memcmp',0x64dfb50),(177,4,iterator.name,helper),
    (406,2,'LCPI',0x451210),(418,2,'LCPI',0x450170),
    (501,2,'data.rel.ro',0x643b488),(507,9,'panic_const_add_overflow',0x64df520)])
hv, _ = compare(iterator, helper, 534, [
    (507,2,'data.rel.ro',0x642fbc0),(513,9,'unwrap_failed',0x64df830),
    (522,2,'data.rel.ro',0x642e318),(528,9,'unwrap_failed',0x64df830)])
check(code[176] == 0xe8 and rel32(code, cv, 177) == hv)
for i in range(177,181):
    bad = bytearray(code)
    bad[i] ^= 1
    check(rel32(bad, cv, 177) != hv)
print('linked iterator edge verified, four displacement mutations rejected')
