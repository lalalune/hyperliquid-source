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
        print('node115', digest, flush=True)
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
        print(f'FDE {pos:#x} CIE {cie:#x} [{ENTRY:#x},{ENTRY+span:#x})', flush=True)
        rela = elf.get_section_by_name('.rela.dyn')
        assert rela['sh_entsize'] == 24
        refs = [addr for addr, info, add in struct.iter_unpack('<QQq', rela.data())
                if info == 8 and add == ENTRY]
        assert sorted(refs) == [0x64862f0, 0x6487058]
        print('R_X86_64_RELATIVE', *map(hex, refs), flush=True)
        text = elf.get_section_by_name('.text')
        offset = ENTRY - text['sh_addr']
        assert 0 <= offset <= text['sh_size'] - span
        f.seek(text['sh_offset'] + offset)
        body = f.read(span)
        print('body sha256', hashlib.sha256(body).hexdigest(), flush=True)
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
    print('lib.rs sha256', hashlib.sha256(SRC.read_bytes()).hexdigest(), flush=True)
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
    print(len(counts), 'matches: RAX count cursor_delta remaining_length all_32768_slot_bytes', flush=True)


def main():
    if not __debug__:
        raise RuntimeError('run without -O')
    body = read_leaf()
    ins = decode(body)
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex():14} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)
    raw = probe()
    print('probe stdout sha256', hashlib.sha256(raw).hexdigest(), flush=True)
    compare(ins, raw)
    corrupt = bytearray(body)
    corrupt[0x4332fc4 - ENTRY] = 31
    try:
        compare(decode(corrupt), raw)
    except ValueError as e:
        print('rejected add rcx,31:', e, flush=True)
    else:
        raise AssertionError('corrupt cursor stride accepted')


if __name__ == '__main__':
    main()
