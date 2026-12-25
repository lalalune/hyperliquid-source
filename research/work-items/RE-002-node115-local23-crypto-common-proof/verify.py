from pathlib import Path
import subprocess
from hashlib import sha256
from struct import iter_unpack, pack_into, unpack_from
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
db = Path('src/node115-db/vendor')
scratch = TemporaryDirectory(dir="work", prefix="local23-crypto-common-")
out = Path(scratch.name)
rust = ['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu', '-O',
        '-Coverflow-checks=yes', '-L', str(out), '--cap-lints=allow']


def build(folder, deps='', features=''):
    path = Path(folder) if '/' in folder else db / folder
    name = path.name.rsplit('-', 1)[0].replace('-', '_')
    args = ['--crate-name', name, '--crate-type=rlib', '--out-dir', str(out)]
    if name != 'generic_array':
        args.append('--edition=2018')
    for dep in deps.split():
        args.extend(['--extern', f'{dep}={out}/lib{dep}.rlib'])
    for flag in features.split():
        args.extend(['--cfg', f'feature="{flag}"'])
    subprocess.run(rust + args + [str(path / 'src/lib.rs')], check=True)


build('src/node115-l1-block-number-precompile/vendor/typenum-1.20.1')
build('src/net-utils/vendor/cfg-if-1.0.5')
build('cpufeatures-0.2.17')
build('generic-array-0.14.9', 'typenum')
build('crypto-common-0.1.6', 'generic_array typenum')
build('block-buffer-0.10.4', 'generic_array')
build('digest-0.10.7', 'crypto_common block_buffer', 'core-api block-buffer')
build('sha2-0.10.9', 'digest cfg_if cpufeatures')
obj = out / 'probe.o'
subprocess.run(rust + ['--edition=2021', '--crate-type=lib', '--emit=obj',
                       '--extern', 'sha2', '--extern', 'crypto_common',
                       str(packet / 'probe.rs'), '-o', str(obj)], check=True)

def digest(data):
    return sha256(data).hexdigest()


def differences(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


assert __debug__, 'run without -O'
node = Path('artifacts/node/115/hl-node')
binary = node.read_bytes()
assert digest(binary) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest(binary))
print(subprocess.check_output(rust[:2] + ['-V'], text=True).strip())
with node.open('rb') as f:
    elf = ELFFile(f)
    sections = {s.name: s for s in elf.iter_sections()}
    dyn = sections['.dynsym']
    relative, imports = {}, {}
    for addr, info, addend in iter_unpack('<QQq', sections['.rela.dyn'].data()):
        if info == 8:
            relative[addr] = addend
        elif info & 0xffffffff == 6:
            imports[addr] = dyn.get_symbol(info >> 32).name


def read(section, va, size):
    s = sections[section]
    delta = va - s['sh_addr']
    assert 0 <= delta <= s['sh_size'] - size
    pos = s['sh_offset'] + delta
    return binary[pos:pos + size]


base = relative[0x64bff80]
assert base == 0x5bed690 and relative[0x64bff88] == base + 704
assert relative[0x64e1420] == 0x5c63ed0 and relative[0x64df870] == 0x1681dc0
assert imports[0x64df508] == 'memcpy' and imports[0x64df750] == 'memset'
target = read('.text', base, 704)
assert digest(target) == 'f94243c1030d3387e21638757484d4ff53cea7904d5d529ae3566946fd5d0c49'
print('RELATIVE 64bff80 -> %x, 64e1420 -> 5c63ed0, 64df870 -> 1681dc0' % base)

with obj.open('rb') as f:
    probe = ELFFile(f)
    raw = probe.get_section_by_name('.text.probe').data()
    assert digest(raw) == 'cd367c54a8528648cfe2f60a69a3d8622a5a7880ce6795b3b29d371f132d882c'
    print('object .text.probe', digest(raw))
    print('target .text slice', digest(target))
    diff = differences(raw, target)
    print('raw differences', len(diff), ' '.join('%x' % x for x in diff))
    iv = probe.get_section_by_name('.rodata.cst32').data()
    assert len(iv) == 32 and binary.count(iv) == 1 and binary.index(iv) == 0x457ae0
    fields = probe.get_section_by_name('.rela.text.probe')
    symbols = probe.get_section(fields['sh_link'])
    frame = probe.get_section_by_name('.eh_frame').data()
    linked = bytearray(raw)
    control = bytearray(raw)
    locations = []
    for r in fields.iter_relocations():
        off, kind = r['r_offset'], r['r_info_type']
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name
        alternate = None
        if kind == 9:
            if 'sha25611compress256' in name:
                name = 'compress256'
            elif 'panic_const_mul_overflow' in name:
                name = 'mul_overflow'
            dest = {'memcpy': 0x64df508, 'memset': 0x64df750,
                    'compress256': 0x64e1420, 'mul_overflow': 0x64df870}[name]
        else:
            assert kind == 2 and sym['st_value'] == 0
            section = probe.get_section(sym['st_shndx'])
            if section.name == '.rodata.cst32':
                name, dest = 'IV', binary.index(iv)
            else:
                assert section.name.startswith('.data.rel.ro.')
                line, col = unpack_from('<II', section.data(), 16)
                assert line == 62 and col in (54, 23)
                name = 'core_api.rs:%d:%d' % (line, col)
                candidates = sorted(a for a, p in relative.items()
                                    if p == 0x448c35 and unpack_from(
                                        '<QII', read('.data.rel.ro', a, 24), 8
                                    ) == (58, line, col))
                alternate, dest = candidates
                assert read('.rodata', relative[dest], 58).endswith(b'/sha2/src/core_api.rs')
                locations.append(dest)
        assert raw[off:off+4] == bytes(4)
        for buf, place in ((linked, dest), (control, alternate or dest)):
            pack_into('<i', buf, off, place + r['r_addend'] - base - off)
        print('%03x type=%d %-18s %08x %+d %s' %
              (off, kind, name, dest, r['r_addend'], linked[off:off+4].hex()))
    assert fields.num_relocations() == 12 and locations == [0x64c0100, 0x64c0118]

assert linked == target
print('linked 704/704', digest(linked))
bad = differences(control, target)
assert bad
print('reject earlier location pair', len(bad), ' '.join('%x' % x for x in bad))

cie, fde = 0xca6ed8, 0xfdad40
assert len(frame) == 96 and frame[:24] == read('.eh_frame', cie, 24)
record = bytearray(frame[24:])
assert unpack_from('<IIiI', record) == (68, 28, 0, len(raw))
pack_into('<Ii', record, 4, fde + 4 - cie, base - (fde + 8))
assert record == read('.eh_frame', fde, 72)
print('CIE %x 24/24 FDE %x 72/72' % (cie, fde), digest(record))
record[8] ^= 1
assert differences(record, read('.eh_frame', fde, 72)) == [8]
print('reject FDE PC bit flip at +8')
scratch.cleanup()
