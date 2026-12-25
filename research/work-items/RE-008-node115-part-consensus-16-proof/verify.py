"""Static target comparison and offline Rust tests. Run from repository root."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
SRC = Path('src/node115-peer-address-admission')
SEARCH = 0x57f8e00
GOT = 0x64dfb50


def check(ok, label):
    if not ok:
        raise ValueError(label)


def body(elf, fde, start, size):
    # These two CIEs specify pcrel/sdata4. Read the FDE header itself.
    eh = elf.get_section_by_name('.eh_frame')
    delta, length = struct.unpack_from('<iI', eh.data(), fde - eh['sh_addr'] + 8)
    check((fde + 8 + delta, length) == (start, size), 'FDE extent')
    text = elf.get_section_by_name('.text')
    elf.stream.seek(text['sh_offset'] + start - text['sh_addr'])
    data = elf.stream.read(size)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(data, start)}
    check(sum(i.size for i in ins.values()) == size, 'decode')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in ins, 'branch boundary')
    print(f'FDE {fde:#x} {start:#x}+{size} insns={len(ins)} sha256={sha256(data).hexdigest()}')
    return data, ins


def caller(ins):
    for site, reg, miss, bounds, load in [(0x2a593cc, 'r14', 0x2a59461, 0x2a5947b, 0x2a59477),
                                  (0x2a5941a, 'r15', 0x2a5963e, 0x2a5963e, 0x2a5963a)]:
        expected = [
            'lea rdi, [rbx + 0x6b0]', 'mov rsi, rsp', f'call {SEARCH:#x}',
            'xor ecx, ecx', 'test al, 1', f'jne {miss:#x}',
            'cmp rdx, qword ptr [rbx + 0x6c8]', f'jae {bounds:#x}',
            'add rdx, qword ptr [rbx + 0x6c0]', 'xor eax, eax',
            f'cmp rdx, {reg}', f'cmovae rax, {reg}', 'sub rdx, rax',
            'mov rax, qword ptr [rbx + 0x6b8]', 'lea rcx, [rdx + rdx*2]',
            'lea rax, [rax + rcx*8]', 'add rax, 0x14', f'jmp {load:#x}']
        pc = site - 10
        for want in expected:
            i = ins[pc]
            actual = i.mnemonic + ' ' + i.op_str
            check(actual == want, (hex(pc), actual, want))
            print(f'{pc:x} {i.bytes.hex()} {actual}')
            pc += i.size
        check(ins[load].op_str == ('eax' if reg == 'r14' else 'ebp') + ', dword ptr [rax]', 'load')


def compare(data, built):
    if data != built:
        raise ValueError('body differs')


def rebuild(path, target):
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib',
                    '--emit=obj', '-Copt-level=3', SRC/'lib.rs', '-o', path], check=True)
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and 'ring_search' in s.name]
        raw = section.data()
        check(len(raw) == len(target), 'size')
        placed = bytearray(raw)
        rel = obj.get_section_by_name('.rela' + section.name)
        symbols = obj.get_section(rel['sh_link'])
        check(rel.num_relocations() == 5, 'relocation count')
        for r in rel.iter_relocations():
            off = r['r_offset']
            check((symbols.get_symbol(r['r_info_sym']).name, r['r_info_type'], r['r_addend'])
                  == ('memcmp', 9, -4), 'GOTPCREL')
            struct.pack_into('<i', placed, off, GOT - 4 - (SEARCH + off))
            print(f'memcmp GOTPCREL +{off:#x} -> {GOT:#x}')
        print('raw differences', [j for j, pair in enumerate(zip(raw, target)) if pair[0] != pair[1]])
        compare(target, placed)
        print('after relocation equal', len(target))
        for off in (0x3b, 0x44):
            bad = bytearray(target)
            bad[off] ^= 1
            try:
                compare(bad, placed)
            except ValueError:
                print(f'rejected bit flip +{off:#x}')
            else:
                raise ValueError('mutation accepted')


def main():
    check(sha256(NODE.read_bytes()).hexdigest() == PIN, 'target')
    print(PIN, cs.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with NODE.open('rb') as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name('.rela.dyn')
        slot, = [r for r in rel.iter_relocations() if r['r_offset'] == GOT]
        check(slot['r_info_type'] == 6 and
              elf.get_section(rel['sh_link']).get_symbol(slot['r_info_sym']).name == 'memcmp', 'GLOB_DAT')
        target, ins = body(elf, 0xf97458, SEARCH, 492)
        for pc in (0x57f8e34, 0x57f8e3a, 0x57f8e5a, 0x57f8fd7, 0x57f8fda):
            i = ins[pc]
            print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
        caller(body(elf, 0x116decc, 0x2a59160, 1736)[1])
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        rebuild(Path(tmp)/'ring.o', target)
    for flags in ([], ['--release']):
        cmd = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '-j2',
               '--manifest-path', str(SRC/'Cargo.toml'), *flags]
        print(' '.join(cmd))
        log = subprocess.check_output(cmd, text=True)
        print('\n'.join(line for line in log.splitlines() if line.startswith('test ')))


if __name__ == '__main__':
    main()
