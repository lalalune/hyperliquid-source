"""Static #115 comparison. Only the locally built Rust probe runs."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / 'src/node115-reverse-word256/lib.rs'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY = 0x4332f70


def read_leaf():
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        assert digest == SHA
        print('node115', digest)
        elf = ELFFile(f)
        assert elf['e_machine'] == 'EM_X86_64' and elf.little_endian
        frame = elf.get_section_by_name('.eh_frame')
        pos = 0xe9cae4
        data = frame.data()
        size, back, rel, span, aug = struct.unpack_from('<IIiIB', data, pos - frame['sh_addr'])
        cie = pos + 4 - back
        assert cie == frame['sh_addr'] == 0xca6ed8
        # zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4
        assert data[8:17] == b'\x01zR\0\x01\x78\x10\x01\x1b'
        assert (size, pos + 8 + rel, span, aug) == (16, ENTRY, 98, 0)
        print(f'FDE {pos:#x} CIE {cie:#x} [{ENTRY:#x},{ENTRY+span:#x})')
        rela = elf.get_section_by_name('.rela.dyn')
        assert rela['sh_entsize'] == 24
        refs = [addr for addr, info, add in struct.iter_unpack('<QQq', rela.data())
                if info == 8 and add == ENTRY]
        assert sorted(refs) == [0x64862f0, 0x6487058]
        print('R_X86_64_RELATIVE', *map(hex, refs))
        text = elf.get_section_by_name('.text')
        offset = ENTRY - text['sh_addr']
        assert 0 <= offset <= text['sh_size'] - span
        f.seek(text['sh_offset'] + offset)
        body = f.read(span)
        print('body sha256', hashlib.sha256(body).hexdigest())
        return body


def decode(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, ENTRY))
    assert len(ins) == 26 and ins[-1].address + ins[-1].size == ENTRY + 98
    assert [i.mnemonic for i in ins] == (
        'mov cmp ja mov lea mov shl mov'.split() + ['mov', 'bswap', 'mov'] * 4
        + 'add mov xor ret mov ret'.split())
    assert ins[2].operands[0].imm == ins[24].address
    assert ins[3].op_str == 'rcx, qword ptr [rdi + 0x118]'
    assert ins[20].op_str.startswith('rcx, ') and ins[21].op_str == 'qword ptr [rdi + 0x118], rcx'
    return ins


def probe():
    print('lib.rs sha256', hashlib.sha256(SRC.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        lib = Path(tmp) / 'libnode115_reverse_word256.rlib'
        exe = Path(tmp) / 'probe'
        cc = ['rustc', '+1.95.0', '--edition=2021', '-O', '-C', 'overflow-checks=yes']
        subprocess.run(cc + ['--crate-name=node115_reverse_word256', '--crate-type=rlib',
                             SRC, '-o', lib], check=True)
        subprocess.run(cc + [HERE / 'probe.rs', '--extern', f'node115_reverse_word256={lib}',
                             '-o', exe], check=True)
        return subprocess.check_output([exe])


def compare(ins, raw):
    # Translate the pinned straight-line success and rejection paths.
    limit = ins[1].operands[1].imm
    step = ins[4].operands[1].mem.disp
    shift = ins[6].operands[1].imm
    advance = ins[20].operands[1].imm
    al = ins[24].operands[1].imm
    source = bytes(range(1, 66))
    record = 32 + 32768
    counts = [*range(1025), 1025, 1 << 63, (1 << 64) - 1]
    assert len(raw) == len(counts) * record
    for k, n in enumerate(counts):
        slots = bytearray([0xa5]) * 32768
        if n <= limit:
            for j in range(8, 20, 3):
                src = ins[j].operands[1].mem.disp
                dst = (n << shift) + ins[j+2].operands[0].mem.disp
                slots[dst:dst+8] = source[src:src+8][::-1]
            expected = (0, n + step, advance, len(source) - advance)
        else:
            expected = ((n & ~255) | al, n, 0, len(source))
        actual = struct.unpack_from('<4Q', raw, k * record)
        if actual != expected:
            raise ValueError(f'count={n} Rust={actual} decoded={expected}')
        assert raw[k*record+32:(k+1)*record] == slots, n
    print(len(counts), 'matches: RAX count cursor_delta remaining_length all_32768_slot_bytes')


EXPECTED_OFFLINE_TXT_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0xe9cae4 CIE 0xca6ed8 [0x4332f70,0x4332fd2)', 'R_X86_64_RELATIVE 0x64862f0 0x6487058', 'body sha256 2284a6038d49dc3add1dc92b244708a1728b9d88418338a7c63c4ea82f675045', '4332f70 488b4730       mov rax, qword ptr [rdi + 0x30]', '4332f74 483dff030000   cmp rax, 0x3ff', '4332f7a 7753           ja 0x4332fcf', '4332f7c 488b8f18010000 mov rcx, qword ptr [rdi + 0x118]', '4332f83 488d5001       lea rdx, [rax + 1]', '4332f87 488b7728       mov rsi, qword ptr [rdi + 0x28]', '4332f8b 48c1e005       shl rax, 5', '4332f8f 48895730       mov qword ptr [rdi + 0x30], rdx', '4332f93 488b5118       mov rdx, qword ptr [rcx + 0x18]', '4332f97 480fca         bswap rdx', '4332f9a 48891406       mov qword ptr [rsi + rax], rdx', '4332f9e 488b5110       mov rdx, qword ptr [rcx + 0x10]', '4332fa2 480fca         bswap rdx', '4332fa5 4889540608     mov qword ptr [rsi + rax + 8], rdx', '4332faa 488b5108       mov rdx, qword ptr [rcx + 8]', '4332fae 480fca         bswap rdx', '4332fb1 4889540610     mov qword ptr [rsi + rax + 0x10], rdx', '4332fb6 488b11         mov rdx, qword ptr [rcx]', '4332fb9 480fca         bswap rdx', '4332fbc 4889540618     mov qword ptr [rsi + rax + 0x18], rdx', '4332fc1 4883c120       add rcx, 0x20', '4332fc5 48898f18010000 mov qword ptr [rdi + 0x118], rcx', '4332fcc 31c0           xor eax, eax', '4332fce c3             ret', '4332fcf b02d           mov al, 0x2d', '4332fd1 c3             ret', 'lib.rs sha256 e2caf4c30ca232a85b964dccd988ed9b14f0ab737c022bf710120be9a035f31a', 'probe stdout sha256 8842d7c2c6495da68df5f8f96737f99eaa564af2d388e4a86fd346eb0dbb662d', '1028 matches: RAX count cursor_delta remaining_length all_32768_slot_bytes', 'rejected add rcx,31: count=0 Rust=(0, 1, 32, 33) decoded=(0, 1, 31, 34)']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
        raise AssertionError('offline.txt exact mismatch')
    if not __debug__:
        raise RuntimeError('run without -O')
    body = read_leaf()
    ins = decode(body)
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex():14} {i.mnemonic} {i.op_str}'.rstrip())
    raw = probe()
    print('probe stdout sha256', hashlib.sha256(raw).hexdigest())
    compare(ins, raw)
    corrupt = bytearray(body)
    corrupt[0x4332fc4 - ENTRY] = 31
    try:
        compare(decode(corrupt), raw)
    except ValueError as e:
        print('rejected add rcx,31:', e)
    else:
        raise AssertionError('corrupt cursor stride accepted')


if __name__ == '__main__':
    main()
