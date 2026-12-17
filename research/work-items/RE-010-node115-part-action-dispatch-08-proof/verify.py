"""RE-010 #3924. Run from repo root, static ELF inputs only."""
import hashlib
import io
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x4548960
RUST = ['rustc', '+1.95.0']
if not __debug__:
    raise RuntimeError('assertions required')


def output(*cmd):
    return subprocess.check_output(cmd, text=True)


def build(tmp):
    flags = ['--edition=2024', '-O', '-Coverflow-checks=yes', '-Ccodegen-units=16',
             '-Csave-temps', '--out-dir', str(tmp)]
    sources = output(*RUST, '--print', 'sysroot').strip() + '/lib/rustlib/src/rust'
    subprocess.run([*RUST, *flags, '--crate-type=rlib', '-Crelocation-model=pic',
                    '-Cembed-bitcode=yes', '--remap-path-prefix', sources + '=/rustc/' + commit,
                    HERE / 'probe.rs'], check=True)
    subprocess.run([*RUST, *flags, '-Clto=thin', '--extern', f'probe={tmp}/libprobe.rlib',
                    HERE / 'driver.rs'], check=True)
    found = []
    for path in tmp.glob('driver.probe.*.rcgu.o.rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if '10insert_mut17h' in sym.name and sym['st_size']:
                assert 'VecDeque' in sym.name and sym['st_value'] == 0
                section = obj.get_section(sym['st_shndx'])
                assert section.data_size == sym['st_size'] == 320
                found.append((obj, section))
    return found


def relocations(obj, section):
    table = obj.get_section_by_name('.rela' + section.name)
    for rel in table.iter_relocations():
        sym = obj.get_section(table['sh_link']).get_symbol(rel['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        yield rel, name


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


def disasm(start, data):
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    return {i.address: i for i in ins}


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


# Object relocation type, symbol fragment, expected PC-relative destination.
bindings = {
    0x2b: (9, '4grow17h', 0x64eaca0),
    0x72: (4, '9wrap_copy17h', 0x457adf0),
    0xa7: (4, '9wrap_copy17h', 0x457adf0),
    0x10f: (2, '.rodata.', 0x7d3dad),
    0x116: (2, '.data.rel.ro.', 0x648f368),
    0x121: (9, 'panic_fmt', 0x64df6b8),
    0x12e: (4, 'drop_in_place$LT$probe..Row', 0x4535f30),
    0x136: (4, '_Unwind_Resume', 0x63f0a50),
    0x13c: (9, 'panic_in_cleanup', 0x64df4c0),
}


def compare(data):
    assert len(data) == len(body), 'extent'
    for off, (_, _, va) in bindings.items():
        assert START + off + 4 + struct.unpack_from('<i', data, off)[0] == va, 'destination'
    assert all(data[i] == body[i] for i in range(len(body)) if i not in mask), 'body'


print('RE-010 #3924', SHA, 'capstone', cs.__version__)
assert hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA
elf = ELFFile(NODE.open('rb'))
version = output(*RUST, '-vV')
commit = re.search(r'commit-hash: (\w+)', version)[1]
print(version.splitlines()[0], output('readelf', '--version').splitlines()[0])
frames = set(re.findall(r'FDE .*?(pc=[0-9a-f]+\.\.[0-9a-f]+)', output('readelf', '-wf', NODE)))
for start, end in [(0x3c193d0, 0x3c1a24b), (START, 0x4548aa0),
                   (0x457adf0, 0x457b026), (0x455f3e0, 0x455f470),
                   (0x4535f30, 0x4535feb), (0x1680cab, 0x1680cbf), (0x1680e80, 0x1680eac)]:
    pc = f'pc={start:016x}..{end:016x}'
    assert pc in frames
    print(pc)
dynamic = output('readelf', '-Wr', NODE)
for slot, va in [(0x64eaca0, 0x455f3e0), (0x64df6b8, 0x1680e80),
                 (0x64df4c0, 0x1680cab), (0x648f368, 0x44f0e9)]:
    line = re.search(rf'^{slot:016x} .*R_X86_64_RELATIVE +{va:x}$', dynamic, re.M)
    assert line
    print(line[0])
assert '<_Unwind_Resume@plt>:' in output('objdump', '-d', '--start-address=0x63f0a50',
                                         '--stop-address=0x63f0a60', NODE)
caller = disasm(0x3c193d0, read(0x3c193d0, 3707))
assert caller[0x3c19af8].mnemonic == 'call' and caller[0x3c19af8].op_str == hex(START)
for va, i in caller.items():
    if 0x3c19aed <= va <= 0x3c19b0b:
        show(i)
target = read(START, 320)
ins = disasm(START, target)
for i in ins.values():
    if i.mnemonic.startswith('j'):
        assert int(i.op_str, 16) in ins
    show(i)
print('instructions', len(ins), 'target sha256', hashlib.sha256(target).hexdigest())
with tempfile.TemporaryDirectory(dir=Path('work').resolve()) as tmp:
    [(obj, section)] = build(Path(tmp))
body = section.data()
print(section.name, hashlib.sha256(body).hexdigest())
print('object', body.hex())
rels = list(relocations(obj, section))
assert sorted(r['r_offset'] for r, _ in rels) == sorted(bindings)
mask = set()
for r, name in rels:
    off = r['r_offset']
    kind, fragment, dest = bindings[off]
    assert r['r_info_type'] == kind and r['r_addend'] == -4 and fragment in name
    assert body[off:off+4] == bytes(4)
    mask.update(range(off, off+4))
    print(hex(off), kind, name, hex(dest))
    if off == 0x12e:
        print('drop body bytes, probe vs target', obj.get_section_by_name(name).data_size, 187)
    if kind == 2:
        data = obj.get_section_by_name(name)
        assert data.data() == read(dest, data.data_size)
        if off == 0x116:
            [(path_rel, path_name)] = relocations(obj, data)
            assert path_rel['r_info_type'] == 1 and path_rel['r_offset'] == 0
            n, line, col = struct.unpack_from('<QII', data.data(), 8)
            path = obj.get_section_by_name(path_name).data()[path_rel['r_addend']:][:n]
            assert path == read(0x44f0e9, n) and (line, col) == (2431, 9)
            print(path.decode(), line, col)
        else:
            assert data.data() == b'index out of bounds'
compare(target)
print('raw equal', sum(x == y for x, y in zip(body, target)), 'unmasked', len(body)-len(mask))
for off, reason in [(0x40, 'body'), (0xc5, 'body'), (0x72, 'destination'), (0x2b, 'destination')]:
    bad = bytearray(target)
    bad[off] ^= 1
    try:
        compare(bad)
    except AssertionError as err:
        assert str(err) == reason
        print('rejected XOR 1 at', hex(off), reason)
    else:
        raise AssertionError('missed mutation')
