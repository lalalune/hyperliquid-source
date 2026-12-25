from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from subprocess import run
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

packet = Path(__file__).resolve().parent
vendor = Path('src/node115-db/vendor')
decoder = Cs(CS_ARCH_X86, CS_MODE_64)


def build(directory):
    for name, version, edition, deps in [
        ('tap', '1.0.1', 2015, []),
        ('wyz', '0.5.1', 2018, ['tap']),
        ('funty', '2.0.0', 2018, []),
        ('radium', '0.7.0', 2018, []),
        ('bitvec', '1.1.1', 2021, ['wyz', 'tap', 'radium', 'funty']),
        ('probe', None, 2021, ['bitvec', 'wyz']),
    ]:
        args = ['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu',
                '--crate-type=lib', '--crate-name', name, f'--edition={edition}',
                '-O', '-Coverflow-checks=yes', '--cap-lints=allow',
                '-L', directory, '--out-dir', directory]
        for dep in deps:
            args += ['--extern', f'{dep}={directory}/lib{dep}.rlib']
        if name == 'radium':
            for width in ('8', '16', '32', '64', 'ptr'):
                args += ['--cfg', 'radium_atomic_' + width]
        if version:
            args += [vendor / f'{name}-{version}/src/lib.rs']
        else:
            args += ['--emit=obj', packet / 'probe.rs']
        run(args, check=True)


def digest(data):
    return sha256(data).hexdigest()


def decode(data, start=0):
    rows = list(decoder.disasm(data, start))
    assert sum(i.size for i in rows) == len(data)
    return {i.address: (i.mnemonic + ' ' + i.op_str).strip() for i in rows}


def target():
    from struct import unpack
    path = Path('artifacts/node/115/hl-node')
    identity = digest(path.read_bytes())
    assert identity == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    print('node115', identity)
    with path.open('rb') as stream:
        elf = ELFFile(stream)

        def read(section, va, n):
            s = elf.get_section_by_name(section)
            offset = va - s['sh_addr']
            assert 0 <= offset <= s['sh_size'] - n
            stream.seek(s['sh_offset'] + offset)
            return stream.read(n)

        cie = 0xca6ed8
        assert read('.eh_frame', cie + 8, 9).hex() == '017a5200017810011b'
        rows = {}
        for fde, start, size in [(0xfd9acc, 0x5bdf210, 26),
                                 (0xfd9afc, 0x5bdf310, 92),
                                 (0xfd9b2c, 0x5bdf610, 711)]:
            back, delta, length = unpack('<Iii', read('.eh_frame', fde + 4, 12))
            assert (fde + 4 - back, fde + 8 + delta, length) == (cie, start, size)
            body = read('.text', start, size)
            print(f'fde={fde:#x} start={start:#x} size={size} sha256={digest(body)}')
            rows.update(decode(body, start))
        empty = read('.text', 0x5bdf210, 26)
        for site, reg, dest in [(0x5bdf6a3, 'r9', 0x5bdf210),
                                (0x5bdf6c2, 'rcx', 0x5bdf310)]:
            assert rows[site].startswith(f'lea {reg}, [rip - ')
            disp, = unpack('<i', read('.text', site + 3, 4))
            assert site + 7 + disp == dest
            print(f'{site:#x} -> {dest:#x}')
    return rows, empty, body


def check(rows, start, expected):
    actual = [rows[a] for a in sorted(rows) if a >= start][:len(expected)]
    assert start in rows and actual == expected, (start, actual, expected)


def consumer(rows):
    check(rows, 0x5bdf6e0, [
        'lea rdi, [rsp + 0x18]', 'mov rsi, r15', 'call r9',
        'mov rdi, qword ptr [rsp + 0x18]', 'test rdi, rdi', 'je 0x5bdf835',
        'mov rdx, qword ptr [rsp + 0x20]', 'mov rax, qword ptr [rsp + 0x28]',
        'mov rbp, qword ptr [rsp + 0x40]', 'mov r14, qword ptr [rsp + 0x48]',
        'test rax, rax', 'je 0x5bdf71d', 'mov rcx, qword ptr [rsp + 0x30]',
        'not rcx', 'and qword ptr [rax], rcx', 'test rdx, rdx', 'je 0x5bdf72e',
        'shl rdx, 3', 'xor esi, esi', 'call qword ptr [rip + 0x900022]',
        'test rbp, rbp', 'jne 0x5bdf83f'])
    check(rows, 0x5bdf835, ['mov rbp, qword ptr [rsp + 0x20]',
                            'mov r14, qword ptr [rsp + 0x28]',
                            'not r14', 'and qword ptr [rbp], r14'])


def compare(obj, empty):
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name('.symtab')

        def get(name):
            symbol, = symbols.get_symbol_by_name(name)
            idx = symbol['st_shndx']
            assert not any(s['sh_type'] in ('SHT_RELA', 'SHT_REL') and
                           s['sh_info'] == idx for s in elf.iter_sections())
            pos = symbol['st_value']
            return elf.get_section(idx).data()[pos:pos + symbol['st_size']]

        for prefix in ('shared', 'exclusive', 'small'):
            narrow = prefix == 'small'
            sizes = list(get(prefix + '_sizes'))
            assert sizes == ([8, 8, 16, 16, 48, 16] if narrow else [8, 8, 24, 24, 64, 16])
            kind = get(prefix + '_kind')
            assert kind == get(prefix + '_present')
            assert list(decode(kind).values()) == ['cmp qword ptr [rdi], 0', 'setne al', 'ret']
            tail = 32 if narrow else 40
            edges = get(prefix + '_edges')
            assert list(decode(edges).values()) == [
                'cmp qword ptr [rdi + 0x10], 0', 'setne al',
                f'cmp qword ptr [rdi + {tail:#x}], 0', 'setne dl', 'ret']
            load = get(prefix + '_load')
            if not narrow:
                assert list(decode(load).values()) == [
                    'cmp qword ptr [rdi], 0', 'je 9', 'xor eax, eax', 'ret',
                    'mov rcx, qword ptr [rdi + 8]', 'mov rax, qword ptr [rdi + 0x10]',
                    'and rax, qword ptr [rcx]', 'ret']
            default = get(prefix + '_empty')
            assert len(default) == len(empty)
            differences = [j for j, pair in enumerate(zip(default, empty)) if pair[0] != pair[1]]
            assert differences == ([6, 20] if narrow else [])
            print(prefix, sizes, 'present=kind', kind.hex(), 'edges', edges.hex(),
                  'load', load.hex(), 'empty_sha256', digest(default), 'diff', differences)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions required')
    rows, empty, caller = target()
    for source, expected in [
        ('wyz-0.5.1/src/comu.rs', 'f1e5982a14a966125a9d20707694465caa4dadcd2efed527d4d860fcd544129f'),
        ('bitvec-1.1.1/src/domain.rs', '8f189a0c89173da30336d2cdff2ef34b1e6ca730cf89d0f878f1b35c7621c5e1'),
    ]:
        assert digest((vendor / source).read_bytes()) == expected
        print(source, expected)
    check(rows, 0x5bdf679, ['test rdx, rdx', 'mov qword ptr [rsp + 8], rdi', 'je 0x5bdf6a3'])
    check(rows, 0x5bdf6d4, ['and r15, 0xfffffffffffffff8', 'movzx ecx, r13b', 'movzx r8d, al'])
    check(rows, 0x5bdf6aa, ['jmp 0x5bdf6d4'])
    check(rows, 0x5bdf6be, ['cmp rdx, 1', rows[0x5bdf6c2], rows[0x5bdf6c9], 'cmove r9, rcx'])
    check(rows, 0x5bdf337, ['mov qword ptr [rdi + 8], rsi', 'mov qword ptr [rdi + 0x10], rdx',
                            'mov byte ptr [rdi + 0x18], al', 'mov byte ptr [rdi + 0x19], r8b',
                            'mov qword ptr [rdi], 0'])
    consumer(rows)
    corrupted = bytearray(caller)
    index = 0x5bdf707 - 0x5bdf610
    assert corrupted[index] == 0x40
    corrupted[index] = 0x38
    altered = decode(bytes(corrupted), 0x5bdf610)
    assert altered[0x5bdf703] == 'mov rbp, qword ptr [rsp + 0x38]'
    try:
        consumer(altered)
    except AssertionError:
        print('REJECT 0x5bdf707 40->38 (tail +40->+32)')
    else:
        raise AssertionError('corrupt caller accepted')
    print('empty', empty.hex())
    for site in (0x5bdf346, 0x5bdf6eb, 0x5bdf6f3, 0x5bdf6fe, 0x5bdf703,
                 0x5bdf731, 0x5bdf835, 0x5bdf83a, 0x5bdf842):
        print(hex(site), rows[site])
    with TemporaryDirectory(dir='work') as directory:
        build(directory)
        compare(Path(directory) / 'probe.o', empty)
