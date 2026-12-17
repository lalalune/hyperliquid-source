"""Run from repository root with the two pinned .crate archives in work/."""
import io
import json
import struct
import subprocess
import tarfile
import tempfile
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(node).hexdigest() == digest
elf = ELFFile(io.BytesIO(node))
print('node115', digest)
inventory = json.loads((here.parent/'RE-002-node115-vendor-inventory/inventory.json').read_text())
facts = json.loads((here.parent/'RE-002-build-provenance/provenance-115.json').read_text())['facts']
vendor, = [x for x in inventory['vendored'] if x['directory'] == 'chrono']
fact, = [x for x in facts if x['key'] == 'crate.z_vendor_dir' and x['value']['dir'] == 'chrono']
assert vendor['version_in_path'] is fact['value']['version_in_path'] is None
prefix = b'z_vendor/chrono/'
ro = elf.get_section_by_name('.rodata')
paths = [s.split(b'\0', 1)[0].decode() for s in ro.data().split(prefix)[1:]]
assert sorted(paths) == vendor['source_files']
assert len(paths) == fact['evidence']['occurrences'] == 19
assert ro['sh_offset'] + ro.data().index(prefix) == int(fact['evidence']['file_offset'], 16)
print('inventory and provenance agree on 19 unversioned paths')
relative = {va: dest for va, kind, dest in struct.iter_unpack(
    '<QQq', elf.get_section_by_name('.rela.dyn').data()) if kind == 8}
index = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    start, end, _, _, fde, cie, *_ = line.split()
    index[int(start, 16)] = tuple(int(x, 16) for x in (end, fde, cie))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, n):
    offset, = elf.address_offsets(va, n)
    return node[offset:offset+n]


def body(start):
    end, fde, cie = index[start]
    back, delta, size = struct.unpack('<IiI', read(fde+4, 12))
    assert fde + 4 - back == cie and fde + 8 + delta == start and start + size == end
    return read(start, size)


def decode(start):
    raw = body(start)
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def rip(i):
    assert any(op.mem.base == X86_REG_RIP for op in i.operands if op.type == 3)
    return i.address + i.size + i.disp


sub, iso = 0x162a160, 0x162ab10
names = {sub: 'NaiveDateTime18checked_sub_signed', iso: 'IsoWeek8from_yof'}
helpers = {0x162a9a0: 'NaiveTime22overflowing_add_signed', 0x16290d0: 'NaiveDate8add_days',
           0x1681de0: 'panic_const_neg_overflow', 0x1681e40: 'panic_const_sub_overflow',
           0x1681da0: 'panic_const_add_overflow', 0x1681e20: 'panic_const_shr_overflow'}
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
for start, name in (names | helpers).items():
    row, = [w for w in windows if w['start'] == start]
    assert sha256(body(start)).hexdigest() == row['target_body_sha256']
    if name.startswith('panic_const'):
        operation = {0x1681de0: 'negate', 0x1681e40: 'subtract',
                     0x1681da0: 'add', 0x1681e20: 'shift right'}[start]
        msg = f'attempt to {operation} with overflow'.encode()
        assert read(rip(decode(start)[start+7]), len(msg)) == msg
        print(hex(start), msg.decode())
    else:
        assert name in row['label']
    if start in names:
        assert row['relocation_qualified'] and '0.4.38/0.4.41' in row['label']
del windows


def check_call(i, target):
    assert i.mnemonic == 'call' and relative[rip(i)] == target


caller = decode(0x2bdf8f0)
sites = [0x2be3e33, 0x2be3f02, 0x2be3f8f, 0x2be4272, 0x2be42ff]
for site in sites:
    check_call(caller[site], sub)
print('0x2bdf8f0 -> checked_sub_signed', *map(hex, sites))
for addr, i in caller.items():
    if 0x2be3e23 <= addr <= 0x2be3e5e:
        print(hex(addr), i.mnemonic, i.op_str)
assert caller[0x2be3e42].operands[0].imm == caller[0x2be3e49].operands[0].imm == 0x2be3e5e
assert caller[0x2be3e42].mnemonic == 'je' and caller[0x2be3e49].mnemonic == 'jle'
assert caller[0x2be3e44].mnemonic == 'cmp'
cutoff = caller[0x2be3e44].operands[1].imm + 1
bad = bytearray(caller[sites[0]].bytes)
struct.pack_into('<i', bad, 2, 0x64e0bc0 - sites[0] - len(bad))
redirect, = md.disasm(bytes(bad), sites[0])
check_call(redirect, iso)
try:
    check_call(redirect, sub)
except AssertionError:
    print('control: rejected caller displacement redirected to valid from_yof slot')
else:
    raise RuntimeError('redirect accepted')

for base in (0x150e1d0, 0x17514e0, 0x2e41fb0, 0x41cae90, 0x473c830, 0x4ee55d0):
    ins = decode(base)
    for off in (0x126d, 0x149f, 0x16c5, 0x1919):
        check_call(ins[base+off], iso)
print('six formatter FDEs -> from_yof at +126d +149f +16c5 +1919')


def records(obj, section):
    rel = obj.get_section_by_name('.rela' + section.name)
    symbols = obj.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        yield r['r_offset'], r['r_info_type'], symbols.get_symbol(r['r_info_sym']), r['r_addend']


def location(obj, section):
    (offset, kind, sym, add), = records(obj, section)
    assert offset == add == 0 and kind == 1
    length, line, col = struct.unpack_from('<QII', section.data(), 8)
    path = obj.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+length]
    return 'src/' + path.split(b'/src/')[-1].decode(), line, col


def target_location(va):
    length, line, col = struct.unpack('<QII', read(va+8, 16))
    path = read(relative[va], length)
    assert prefix in path
    return path.split(prefix)[1].decode(), line, col


def compare(obj, section, start):
    raw = body(start)
    rebuilt = section.data()
    assert len(raw) == len(rebuilt)
    ins = decode(start)
    fields = {i.address-start+i.disp_offset: i for i in ins.values() if i.disp_size == 4}
    mask = set()
    mismatches = []
    for off, kind, symbol, add in records(obj, section):
        assert add == -4 and not any(x in mask for x in range(off, off+4))
        mask.update(range(off, off+4))
        i = fields[off]
        dest = rip(i)
        if kind == 9:
            assert i.mnemonic == 'call'
            name = helpers[relative[dest]]
            assert name in symbol.name
            detail = f'{name} -> {relative[dest]:#x}'
        else:
            assert kind == 2 and i.mnemonic == 'lea'
            data = obj.get_section(symbol['st_shndx'])
            assert symbol['st_value'] == 0
            if data.data_size == 24:
                want = location(obj, data)
                got = target_location(dest)
                if want != got:
                    mismatches.append((want, got))
                detail = f'object={want} node={got}'
            else:
                assert data.data_size == 400 and read(dest, 400) == data.data()
                detail = '400 equal bytes ' + sha256(data.data()).hexdigest()
        print(f'  +{off:#x} -> {dest:#x}', detail)
    diff = {k for k, (a, b) in enumerate(zip(raw, rebuilt)) if a != b}
    assert diff <= mask and len(mask) == {sub: 32, iso: 40}[start]
    print(hex(start), len(raw), 'raw equal', len(raw)-len(diff), 'outside fields', len(raw)-len(mask))
    return mismatches


def replay(version, checksum):
    archive = Path(f'work/chrono-{version}.crate')
    assert sha256(archive.read_bytes()).hexdigest() == checksum
    print('chrono', version, checksum)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        with tarfile.open(archive) as tar:
            tar.extractall(root, filter='data')
        build = root/'probe'
        (build/'src').mkdir(parents=True)
        (build/'src/main.rs').write_text('fn main() {}\n')
        for file in ('Cargo.toml', 'Cargo.lock'):
            (build/file).write_text((here/(file+'.in')).read_text().replace('0.4.38', version))
        subprocess.run(['cargo', '+1.95.0', 'build', '-j2', '--offline', '--locked',
                        '--release', '--target-dir', 'target'], cwd=build, check=True)
        lib, = (build/'target/release/deps').glob('libchrono*.rlib')
        probe = root/'date.o'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', '--crate-type=lib',
                        '--emit=obj', here/'probe.rs', '-L', f'dependency={lib.parent}',
                        '--extern', f'chrono={lib}', '-o', probe], check=True)
        date = ELFFile(io.BytesIO(probe.read_bytes()))
        for mode, expected in [('on_or_after', cutoff), ('strictly_after', cutoff+1)]:
            section = date.get_section_by_name(f'.text.{mode}_epoch_date')
            cmp, test, ret = md.disasm(section.data(), 0)
            assert (cmp.mnemonic, test.mnemonic, ret.mnemonic) == ('cmp', 'setge', 'ret')
            assert cmp.operands[1].imm == expected
            print(mode, cmp.op_str, test.mnemonic, 'caller signed lower bound', hex(cutoff))
        found = {}
        for member in subprocess.check_output(['ar', 't', lib], text=True).splitlines():
            if not member.endswith('.o'):
                continue
            obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
            for section in obj.iter_sections():
                for start, name in names.items():
                    if section.name.startswith('.text.') and name in section.name:
                        assert start not in found
                        found[start] = compare(obj, section, start)
        assert found[iso] == []
        assert [(x[1], y[1]) for x, y in found[sub]] == (
            [] if version == '0.4.38' else [(500, 475), (498, 473)])


print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
replay('0.4.38', 'a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401')
replay('0.4.41', 'c469d952047f47f91b68d1cba3f10d63c11d73e4636f24f08daf0278abf01c4d')
