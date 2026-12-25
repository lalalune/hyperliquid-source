"""MIT. Run from repository root. Static ELF reads and native library probes."""
import json
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
L1 = Path('src/node115-l1-block-number-precompile/vendor')
DB = Path('src/node115-db/vendor')


def probe(vendor, array, buffer):
    with TemporaryDirectory(dir=HERE.parents[2] / 'work') as tmp:
        out = Path(tmp)
        rust = ['rustc', '+1.95.0', '-L', f'dependency={tmp}', '--out-dir', tmp]
        def library(path, name, *flags, edition='2024'):
            check_output([*rust, '--edition', edition, '--crate-name', name,
                          '--crate-type=rlib', *flags, path / 'src/lib.rs'])
            return ['--extern', f'{name}={out}/lib{name}.rlib']

        ty = library(L1 / 'typenum-1.20.1', 'typenum', '--cfg',
                     'feature="const-generics"', edition='2018')
        ha = library(vendor / f'hybrid-array-{array}', 'hybrid_array', *ty)
        bb = library(vendor / f'block-buffer-{buffer}', 'block_buffer', *ha)
        check_output([*rust, '--edition=2024', *bb, HERE / 'probe.rs'])
        return check_output([out / 'probe'], text=True).splitlines()


def trace(n):
    # Third update only, after two short copies. Counts are helper arguments.
    if n < 64:
        return 64 + n, []
    return (n - 64) & 127, [1, (n - 64) >> 7]


def check_code(code, start):
    decoded = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, start))
    ins = {i.address: i.mnemonic + ' ' + i.op_str for i in decoded}
    def expect(addr, sequence):
        k = list(ins).index(addr)
        for i, expected in zip(decoded[k:], sequence.split('|'), strict=False):
            if ins[i.address] != expected:
                raise ValueError(f'{i.address:#x} {ins[i.address]} expected {expected}')
        assert len(decoded) >= k + len(sequence.split('|'))

    if start == 0x169bd50:
        expect(0x169bd61, 'mov qword ptr [rsp + 8], rcx|mov r12, rdx')
        expect(0x169bde5,
               'mov qword ptr [rsp + 0xf0], 0|mov rbx, qword ptr [rip + 0x4e46358]|'
               'lea r13, [rsp + 0x20]|mov edx, 0x20|mov rdi, r13|call rbx|'
               'lea rbp, [rsp + 0x120]|mov r14, qword ptr [rip + 0x4e436f2]|'
               'mov edx, 0xe0|mov rdi, rbp|mov rsi, r13|call r14|'
               'mov edx, 0x20|mov rdi, rbp|mov rsi, r15|call rbx|'
               'lea r13, [rsp + 0x200]|mov edx, 0xe0|mov rdi, r13|mov rsi, rbp|call r14|'
               'mov rdi, r13|mov rsi, r12|mov rdx, qword ptr [rsp + 8]|call rbx|'
               'lea r15, [rsp + 0x20]|mov edx, 0xe0|mov rdi, r15|mov rsi, r13|call r14|'
               'mov rdi, r15|call 0x5c5f540')
    else:
        expect(0x5c5f696,
               'mov r14, rdx|mov rbx, rdi|mov qword ptr [rdi + 0x40], rcx|'
               'mov qword ptr [rdi + 0x48], rax|mov rdi, qword ptr [rdi + 0xd0]|'
               'mov edx, 0x80|sub rdx, rdi|jb 0x5c5f797|lea r15, [rbx + 0x50]|'
               'mov r13, r14|sub r13, rdx|jae 0x5c5f6fa|lea rax, [rdi + r14]|'
               'cmp rax, 0x81|jae 0x5c5f775|add r15, rdi|mov rdi, r15|mov rdx, r14|'
               'call qword ptr [rip + 0x87fe24]|add r14, qword ptr [rbx + 0xd0]|jae 0x5c5f764')
        expect(0x5c5f6fa,
               'test rdi, rdi|je 0x5c5f72c|lea r14, [rsi + rdx]|add rdi, r15|'
               'call qword ptr [rip + 0x87fdfc]|mov qword ptr [rbx + 0xd0], 0|'
               'mov edx, 1|mov rdi, rbx|mov rsi, r15|call 0x5c63e10|mov rsi, r14|'
               'jmp 0x5c5f72f|mov r13, r14|mov rdx, r13|shr rdx, 7|mov rdi, rbx|'
               'mov r12, rsi|call 0x5c63e10|mov r14d, r13d|and r14d, 0x7f')
        expect(0x5c5f75b, 'mov rdx, r14|call qword ptr [rip + 0x87fda4]|'
                          'mov qword ptr [rbx + 0xd0], r14')


def target():
    path = Path('artifacts/node/115/hl-node')
    assert sha256(path.read_bytes()).hexdigest() == SHA
    print('node115', SHA)
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        def read(va, size):
            off, = elf.address_offsets(va, size)
            stream.seek(off)
            return stream.read(size)

        rel = elf.get_section_by_name('.rela.dyn')
        slots = {r['r_offset']: r for r in rel.iter_relocations()}
        update = 0x5c5f670
        u = slots[0x169bdf8 + 0x4e46358]
        assert u['r_info_type'] == 8 and u['r_addend'] == update
        copy = 0x169be16 + 0x4e436f2
        assert copy == 0x5c5f6e4 + 0x87fe24 == 0x5c5f70c + 0x87fdfc == 0x5c5f764 + 0x87fda4
        m = slots[copy]
        assert m['r_info_type'] == 6 and elf.get_section(rel['sh_link']).get_symbol(m['r_info_sym']).name == 'memcpy'
        for fde, va, size in [(0xcc5330, 0x169bd50, 467), (0xfe02f4, update, 308),
                              (0xfe03e8, 0x5c63e10, 165)]:
            delta, span = unpack_from('<iI', read(fde + 8, 8))
            assert (fde + 8 + delta, span) == (va, size)
            print(f'fde={fde:#x} [{va:#x},{va+size:#x})')
        caller = read(0x169bd50, 467)
        body = read(update, 308)
        check_code(caller, 0x169bd50)
        check_code(body, update)
        print('0x64e2150 -> update 0x169be05/2f/52 lengths=32,32,rcx')
        print('0x64df508 -> memcpy size=224 rsp+20->120->200->20 (hex) cursor=+d0:u64')
        for va, length in [(0x169bde5, 12), (0x5c5f6c0, 5), (0x5c5f717, 16),
                           (0x5c5f72f, 18), (0x5c5f764, 7)]:
            print(hex(va), read(va, length).hex())

    row, = [r for r in json.loads(Path('research/byte-windows/dep-p20-sha512-engine.json').read_text())['windows']
            if r['start'] == update]
    src = row['source']
    obj = Path(src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
    assert len(obj) == len(body) == row['end'] - update
    for data, digest in [(body, row['target_body_sha256']), (obj, src['body_sha256'])]:
        assert sha256(data).hexdigest() == digest
        print('update sha256', digest)
    model = json.loads(Path(row['evidence']).read_text())['models'][1]
    assert model['body_sha256'] == src['body_sha256']
    mask = set()
    for field in model['relocations']:
        assert field['type'] in (2, 4, 9) and field['width'] == 4
        mask.update(range(field['offset'], field['offset'] + 4))
    diff = [i for i in range(len(body)) if body[i] != obj[i]]
    assert len(diff) == 36 and set(diff) <= mask and len(mask) == 52
    print('raw equal=272/308 outside fields=256/256 diff offsets', *diff)
    for data, base, va, byte in [(body, update, 0x5c5f6c3, 0x77),
                                 (caller, 0x169bd50, 0x169be3a, 0xd0)]:
        bad = bytearray(data)
        bad[va - base] = byte
        try:
            check_code(bytes(bad), base)
        except ValueError as e:
            print('rejected', e)
        else:
            raise AssertionError('accepted mutation')


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    target()
    for vendor, array, buffer in [(DB, '0.4.15', '0.12.1'), (L1, '0.4.16', '0.12.2')]:
        rows = probe(vendor, array, buffer)
        assert len(rows) == 321
        print('hybrid-array', array, 'block-buffer', buffer, 'sizes array/eager/lazy=128/128/129')
        for n, row in enumerate(rows):
            pos, calls = trace(n)
            eager = [x for x in calls if x]
            lazy_pos = pos or 128
            lazy = [] if n <= 64 else [1] + ([(n-65)//128] if n >= 193 else [])
            assert row == f'{n} {pos} {eager} {lazy_pos} {lazy}', row
            if n in (63, 64, 65, 191, 192, 193, 320):
                print(f'n={n} target={pos}/{calls} eager={pos}/{eager} lazy={lazy_pos}/{lazy}')
        print('321 lengths checked; eager omits zero count for 64..191; lazy cursor differs at 64,192,320')


if __name__ == '__main__':
    main()
