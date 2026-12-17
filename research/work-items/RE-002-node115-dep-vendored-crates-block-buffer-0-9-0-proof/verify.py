"""Static RE-002 replay from repository root. No linked probe or target execution."""
import hashlib
import io
import shutil
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    'block-buffer-0.9.0': '4152116fd6e9dadb291ae18fc1ec3575ed6d84c29642d97890f4b4a3417297e4',
    'sha2-0.9.9': '4d58a1e1bf39749807d89cf2d98ac2dfa0ff1cb3faa38fbb64dd88ac8013d800',
    'generic-array-0.14.7': '85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a',
    'typenum-1.18.0': '1dccffe3ce07af9386bfd29e80c0ab1a8205a2fc34e4bcd40364df902cfa8f3f',
    'version_check-0.9.5': '0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a',
}
BB = 'block-buffer-0.9.0/src/lib.rs'
SHA = 'sha2-0.9.9/src/sha512.rs'
HELPER = 0x5c63e10
PANICS = {0x1681da0: 'panic_const_add_overflow', 0x1681e40: 'panic_const_sub_overflow',
          0x16817e0: 'slice_index_fail', 0x1680cbf: 'panic_bounds_check'}
digest = lambda b: hashlib.sha256(b).hexdigest()


def build(root):
    for name, pin in PINS.items():
        data = Path('work/bb-inputs', name + '.crate').read_bytes()
        assert digest(data) == pin, name
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(root, filter='data')
    assert (root / SHA).read_text().splitlines()[29].strip() == 'self.len += (input.len() as u128) << 3;'
    shutil.copy(HERE / 'caller.rs', root)
    (root / 'Cargo.toml').write_text("""[package]
name="probe"
version="0.1.0"
edition="2021"
[lib]
path="caller.rs"
[dependencies]
block-buffer={path="block-buffer-0.9.0"}
generic-array="=0.14.7"
[profile.release]
overflow-checks=true
[patch.crates-io]
typenum={path="typenum-1.18.0"}
version_check={path="version_check-0.9.5"}
generic-array={path="generic-array-0.14.7"}
""")
    subprocess.run('cargo +1.95.0 rustc --offline -j2 --release --target-dir target -- --emit=obj'.split(),
                   cwd=root, check=True)
    obj, = (root / 'target/release/deps').glob('probe-*.o')
    return ELFFile(io.BytesIO(obj.read_bytes()))


def extent(start, end, fde):
    length, cie, delta, size = struct.unpack('<IIiI', read(fde, 16))
    assert length >= 12 and fde + 4 - cie == 0xca6ed8
    assert fde + 8 + delta == start and start + size == end


def location(addr):
    r = dyn[addr]
    assert r['r_info'] == 8
    n, line, col = struct.unpack('<QII', read(addr + 8, 16))
    path = read(r['r_addend'], n).decode()
    return path.removeprefix('/home/ubuntu/hl/code_Mainnet/z_vendor/'), line, col


def compare(name, start, body):
    section = '.text.' + name
    src = obj.get_section_by_name(section).data()
    assert len(src) == len(body)
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    starts = {i.address for i in ins}
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts for i in branches)
    mask, edges = set(), []
    for r in obj.get_section_by_name('.rela' + section).iter_relocations():
        off = r['r_offset']
        assert r['r_addend'] == -4
        i, = [i for i in ins if i.address + i.size == start + off + 4]
        dest = start + off + 4 + struct.unpack_from('<i', body, off)[0]
        sym = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        kind = r['r_info_type']
        if kind == 4:
            assert i.mnemonic == 'call' and i.imm_size == 4
            assert '7process' in obj.get_section(sym['st_shndx']).name
            assert dest == HELPER, 'helper edge'
            label = 'process'
        else:
            assert i.disp_size == 4 and i.operands[-1].mem.base == cs.x86.X86_REG_RIP
            if kind == 9:
                assert i.mnemonic == 'call'
                link = dyn[dest]
                if link['r_info_type'] == 6:
                    label = elf.get_section_by_name('.dynsym').get_symbol(link['r_info_sym']).name
                    assert sym.name == label and label in ('memcpy', 'memset')
                else:
                    assert link['r_info'] == 8
                    label = PANICS[link['r_addend']]
                    assert sym.name.endswith(label)
                    label += '@%x' % link['r_addend']
            else:
                assert kind == 2 and i.mnemonic == 'lea'
                path, line, col = location(dest)
                record = obj.get_section(sym['st_shndx'])
                n, row, column = struct.unpack_from('<QII', record.data(), 8)
                pointer, = obj.get_section_by_name('.rela' + record.name).iter_relocations()
                file_sym = obj.get_section_by_name('.symtab').get_symbol(pointer['r_info_sym'])
                pos = file_sym['st_value'] + pointer['r_addend']
                file = obj.get_section(file_sym['st_shndx']).data()[pos:pos+n].decode()
                if path == BB:
                    assert file.endswith(BB) and (line, col) == (row, column)
                else:
                    assert (path, line, col) == (SHA, 30, 9)
                    assert (file, row, column) == ('caller.rs', 24, 5)
                label = f'{line}:{col}<-{row}:{column}'
        mask.update(range(off, off+4))
        edges.append(f'+{off:x} {dest:x} {label}')
    assert all(x == y for j, (x, y) in enumerate(zip(body, src)) if j not in mask), 'code difference'
    return len(ins), len(branches), len(mask), edges


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == NODE
    print('RE-002 node115', NODE, 'capstone', cs.__version__, 'elftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    dyn = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(va, length):
        offset, = elf.address_offsets(va, length)
        return data[offset:offset+length]

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    extent(HELPER, 0x5c63eb5, 0xfe03e8)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = build(Path(tmp))
        for name, start, end, fde in [('finish', 0x5c5f540, 0x5c5f66a, 0xfe02b4),
                                      ('update', 0x5c5f670, 0x5c5f7a4, 0xfe02f4)]:
            extent(start, end, fde)
            body = read(start, end-start)
            count, jumps, masked, edges = compare(name, start, body)
            print(name, hex(start), hex(end), digest(body), count, 'instructions', jumps, 'branches',
                  len(body)-masked, 'equal', masked, 'relocation bytes')
            print(*edges, sep='\n')
            for off, reason in [(1, 'code difference'), (0x3a if name == 'finish' else 0xb3, 'helper edge')]:
                bad = bytearray(body)
                bad[off] ^= 1
                try:
                    compare(name, start, bad)
                except AssertionError as error:
                    assert str(error) == reason
                    print('rejected', hex(start+off), reason)
                else:
                    raise AssertionError('accepted corruption')
