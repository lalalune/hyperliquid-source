"""Run from repository root. Only the newly built source probe is executed."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
V = P.parent / 'RE-002-node115-vendor-inventory'
B = P.parent / 'RE-002-build-provenance'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE = 'ark-ff-0.5.0'
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor/' + CRATE + '/'
ROOT = VENDOR + 'src'
digest = lambda b: hashlib.sha256(b).hexdigest()
read = lambda p: json.loads(p.read_bytes())
inv = read(V/'inventory.json')
prior = read(V/'source-coordinate-results.json')
assert inv['target']['sha256'] == prior['node_sha256'] == SHA
assert digest((V/'inventory.json').read_bytes()) == prior['inventory_sha256']
[entry] = [d for d in inv['vendored'] if d['directory'] == CRATE]
assert not any('ark-ff' in d['directory'] for d in inv['forks'])
assert digest((P/'bits.rs').read_bytes()) == 'b2d90dee41a62b3872d0576d24b2afd4303d44e872b50e1d941f69d196175041'
image = Path(inv['target']['path']).read_bytes()
assert digest(image) == SHA
elf = ELFFile(io.BytesIO(image))
sec = elf.get_section_by_name
assert elf['e_machine'] == 'EM_X86_64'
print('node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
for fact in read(B/'provenance-115.json')['facts']:
    if fact['key'] == 'comment' and fact['value'].startswith(('rustc version', 'Linker:')):
        assert image.startswith(fact['value'].encode(), int(fact['evidence']['file_offset'], 16))
        print(fact['value'])
    if fact['key'] == 'crate.z_vendor_dir' and fact['value']['dir'] == CRATE:
        evidence = fact['evidence']
        marker = b'z_vendor/ark-ff-0.5.0/'
        assert image.index(marker) == int(evidence['file_offset'], 16)
        assert image.count(marker) == evidence['occurrences'] == 5
        print('vendor', evidence)

def data(name, va, n):
    s = sec(name)
    i = va - s['sh_addr']
    assert 0 <= i <= s['sh_size'] - n
    off = s['sh_offset'] + i
    return image[off:off+n]

rel = {slot: dest for slot, kind, dest in struct.iter_unpack('<QQq', sec('.rela.dyn').data())
       if kind == 8}
ro = sec('.rodata')
paths = {ro['sh_addr'] + ro.data().index((VENDOR + f).encode()): f
         for f in entry['source_files']}
locations = {}
for slot, ptr in rel.items():
    if ptr in paths:
        name = paths[ptr]
        length, line, col = struct.unpack('<QII', data('.data.rel.ro', slot+8, 16))
        assert data('.rodata', ptr, length) == (VENDOR+name).encode()
        locations[slot] = (name, line, col)
[prev] = [d for d in prior['comparisons'] if d['recorded_directory'] == CRATE]
assert len(set(locations.values())) == prev['inside_line'] == prev['coordinates'] == 6
assert len(paths) == prev['files_present'] == 5
if len(sys.argv) == 2:
    archive = Path(sys.argv[1]).read_bytes()
    assert digest(archive) == read(V/'archive-checksums.json')[CRATE]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        def get(f):
            return tar.extractfile(CRATE+'/'+f).read()
        print('archive', digest(archive), json.loads(get('.cargo_vcs_info.json')))
        for name in ('LICENSE-MIT', 'src/bits.rs'):
            assert get(name) == (P/Path(name).name).read_bytes()
        for name, line, col in sorted(set(locations.values())):
            row = get(name).decode().splitlines()[line-1]
            assert row[col-1:].startswith('self.s.as_ref()[part]' if name == 'src/bits.rs' else 'unwrap()')
            print(name, line, col, row.strip())

# Selected .eh_frame entries use pcrel sdata4 initial_location and 4-byte range.
sites = {
    0x145df00: [0x145e582],
    0x5be9a10: [0x5bea569, 0x5bea57d, 0x5bea5bc],
    0x5beb600: [0x5beb9c1],
    0x5c22040: [0x5c25e4c],
    0x5c34250: [0x5c34439],
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
with open('work/index/node-115-fde.tsv') as index:
    next(index)
    for row in index:
        start, end, _, _, fde, cie, *_ = row.split()
        a, z = int(start, 16), int(end, 16)
        if a not in sites:
            continue
        f = int(fde, 16)
        delta, pc, size = struct.unpack('<IiI', data('.eh_frame', f+4, 12))
        assert f+4-delta == int(cie, 16) and (f+8+pc, size) == (a, z-a)
        body = data('.text', a, size)
        code = list(md.disasm(body, a))
        assert sum(i.size for i in code) == size
        ins.update({i.address:i for i in code})
        print('FDE', f'{f:x} {a:x}..{z:x}', digest(body))

def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp

def follow(a, table):
    lea = ins[a]
    assert lea.mnemonic == 'lea'
    loc = rip(lea)
    bits = locations[loc][0] == 'src/bits.rs'
    assert lea.op_str.startswith('rdx,' if bits else 'rdi,')
    path = []
    for _ in range(5):
        i = ins[a]
        path.append(f'{a:x}:{i.bytes.hex()}')
        if i.mnemonic == 'call':
            got = rip(i)
            expected = (0x64df620, 0x1680cbf) if bits else (0x64df830, 0x1680c10)
            assert (got, table[got]) == expected, 'wrong panic relocation'
            return loc, ' '.join(path), got, table[got]
        assert i.mnemonic in ('lea', 'mov', 'jmp')
        a = i.operands[0].imm if i.mnemonic == 'jmp' else a+i.size
    raise ValueError('missing panic call')

# Enumerate all location LEAs within the selected frames and direct branch inputs.
refs_found = {a for a, i in ins.items() if i.mnemonic == 'lea'
              and i.operands[1].mem.base == cs.x86.X86_REG_RIP and rip(i) in locations}
assert refs_found == set(sum(sites.values(), []))
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
        if i.operands[0].imm in refs_found | {0x145e578, 0x5beb9ba}:
            print('edge', hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
seen = set()
for group in sites.values():
    for address in group:
        loc, route, got, dest = follow(address, rel)
        print(f'{loc:x}', *locations[loc], route, f'GOT {got:x}->{dest:x}')
        seen.add(loc)
assert seen == locations.keys() and len(seen) == 7
try:
    follow(0x145e582, {**rel, 0x64df620:rel[0x64df830]})
except AssertionError as e:
    assert str(e) == 'wrong panic relocation'
    print('control: bounds GOT redirected to unwrap rejected')
else:
    raise ValueError('accepted corrupt relocation')

# Bind the static loop transcriptions below to the reviewed instructions.
for a, z, sha in [
    (0x145df6c, 0x145e002, '674c5229160c7e3a58f4b42be1704a1d0289fd0059d63805b1cdaff513435d75'),
    (0x5beb95c, 0x5beb9d6, '23035abfce56c7b9a3c3e348d84e9e81e553583aa7f77a97eee497ac972ff632')
]:
    assert digest(data('.text', a, z-a)) == sha
    while a < z:
        i = ins[a]
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        a += i.size
    assert a == z

assert ins[0x145df8f].operands[1].imm == ins[0x145dfcb].operands[1].imm == 6
assert ins[0x5beb97b].operands[1].imm == 6
assert ins[0x145e589].operands[1].imm == 2
assert ins[0x5beb9c8].operands[1].imm == 4

def trace(words, shift=6):
    # One character per first helper call, 1 iff second call also taken.
    out = ''
    if len(words) == 2:
        rbx = ins[0x145df6c].operands[1].imm
        while rbx:
            rbx -= 1
            r13 = words[rbx >> shift] >> (rbx & 63)
            if not out and not r13 & 1:  # bt / jae
                continue
            out += str(r13 & 1)
    else:
        r14 = ins[0x5beb95c].operands[1].imm
        al = 0
        while r14:
            r14 -= 1
            bl = (words[r14 >> shift] >> (r14 & 63)) & 1
            if not (bl | al):
                continue
            out += str(bl)
            al = 1
            assert r14 + 1 < 0x102
    return out

constant = data('.rodata', rip(ins[0x145df73]), 16)
cases = [struct.unpack('<QQ', constant)]
for n in (2, 4):
    for x in [0, (1 << (64*n))-1] + [1 << k for k in range(64*n)]:
        cases.append(struct.unpack('<'+'Q'*n, x.to_bytes(8*n, 'little')))
inputs = ''.join(' '.join(f'{w:x}' for w in words)+'\n' for words in cases)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    obj, exe = Path(tmp)/'probe.o', Path(tmp)/'probe'
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust+['-Vv'], text=True).strip())
    subprocess.run(rust+['--edition=2021', '-O', f'--remap-path-prefix={P}={ROOT}',
                         f'--emit=obj={obj},link={exe}', P/'probe.rs'], check=True)
    o = ELFFile(io.BytesIO(obj.read_bytes()))
    def refs(section):
        rs = o.get_section_by_name('.rela'+section)
        syms = o.get_section(rs['sh_link'])
        for r in rs.iter_relocations():
            yield r, syms.get_symbol(r['r_info_sym'])
    (pc, meta), (call, panic) = refs('.text.advance')
    assert (pc['r_info_type'], pc['r_addend'], call['r_info_type'], call['r_addend']) == (2,-4,9,-4)
    assert panic.name.endswith('18panic_bounds_check')
    location = o.get_section(meta['st_shndx'])
    [(pointer, filename)] = refs(location.name)
    assert (pointer['r_offset'], pointer['r_info_type']) == (0,1)
    offset = filename['st_value'] + pointer['r_addend']
    length = struct.unpack_from('<Q', location.data(), 8)[0]
    path = o.get_section(filename['st_shndx']).data()[offset:offset+length]
    print('source string offset', hex(offset), path.decode())
    assert path == (ROOT+'/bits.rs').encode()
    for slot in (0x63f7360, 0x64c0b50):
        assert path == data('.rodata', rel[slot], len(path))
        assert location.data()[8:] == data('.data.rel.ro', slot+8, 16)
    print('advance', o.get_section_by_name('.text.advance').data().hex(),
          pc['r_offset'], call['r_offset'], panic.name, location.data().hex())
    actual = subprocess.check_output([exe], text=True, input=inputs).splitlines()
expected = list(map(trace, cases))
assert actual == expected
print('constant LE', constant.hex(), 'trace', actual[0], 'calls', len(actual[0]), actual[0].count('1'))
print('traces matched', len(actual))
bad = bytearray(ins[0x5beb97b].bytes)
bad[-1] ^= 1
[changed] = md.disasm(bytes(bad), 0x5beb97b)
assert changed.mnemonic == 'shr'
errors = sum(trace(w, changed.operands[1].imm) != t for w, t in zip(cases, actual) if len(w)==4)
assert errors > 0
print('control: shr rcx,7', bad.hex(), 'mismatches', errors, '/ 258')
