"""RE-002 #3929. Read ELF and independently linked sections as data only."""
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER, DECODER = 0x142f360, 0x1430990
vendor = Path('src/node115-db/vendor')
prior = Path('research/work-items/RE-002-node115-tokio-alloy-trie-decoders')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    for file, digest in [
        ('alloy-rlp-derive-0.3.17/src/de.rs', 'b40aac6d1189006d15d9c325f2f902752f36023bd0d498a8487c7c161a860468'),
        ('alloy-eip2930-0.2.4/src/lib.rs', '960082490a56f18211f965ac44d6fc7fcc0e7855a4420183148c493a304cd76b'),
        ('alloy-rlp-0.3.17/src/error.rs', '3d52496ddcf00e51b17819332c260e088676f5d90076c6b191ac981dbf8596aa'),
        ('alloy-consensus-2.1.1/src/transaction/eip2930.rs', '87ae91c8eb0b706cc037cb0ab6c65e467c73c83dca892794f036ef0a8238453d'),
    ]:
        check(sha((vendor / file).read_bytes()) == digest, file)
        print('candidate', file, digest)


def bodies(elf):
    windows = json.loads(Path('research/byte-windows/dep-alloy-rlp-flag-pair.json').read_bytes())
    w, = [x for x in windows['windows'] if x['start'] == CALLER]
    s = w['source']
    links = json.loads((prior / 'links.json').read_bytes())
    d, = [x for x in links['functions'] if x['start'] == DECODER]
    frame = elf.get_section_by_name('.eh_frame')
    code = elf.get_section_by_name('.text')

    def read(section, address, n):
        offset = address - section['sh_addr']
        check(0 <= offset <= section['sh_size'] - n, section.name)
        elf.stream.seek(section['sh_offset'] + offset)
        return elf.stream.read(n)

    result = {}
    for start, fde, n, path, off, target, linked in [
        (CALLER, 0x103e2cc, s['length'], Path(s['path']), s['offset'],
         w['target_body_sha256'], s['body_sha256']),
        (DECODER, 0x103e320, d['size'], prior / 'linked.bin', d['offset'],
         '92859ce3c7fd06dd2738edb54842a2d9f32707a211d8d48026681d5df3b34d99',
         d['output_sha256']),
    ]:
        _, cie, delta, size = struct.unpack('<IIiI', read(frame, fde, 16))
        check(fde + 4 - cie == 0x103d604 and fde + 8 + delta == start and size == n, 'FDE')
        raw = read(code, start, n)
        other = path.read_bytes()[off:off+n]
        check(sha(raw) == target and sha(other) == linked, 'section digest')
        diffs = [i for i, (a, b) in enumerate(zip(raw, other)) if a != b]
        check(len(other) == n and not diffs, 'raw comparison')
        print(f'fde={fde:#x} start={start:#x} size={n} target={sha(raw)} linked={sha(other)} diff={diffs}')
        result[start] = raw
    return result


def trace(raw, report=False):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {}
    for start, data in raw.items():
        end = start
        for addr, size, op, args in md.disasm_lite(data, start):
            end = addr + size
            ins[addr] = (end, f'{op} {args}'.strip())
        check(end == start + len(data), 'disassembly')

    def block(addr, pattern):
        first = addr
        actual = []
        for expected in pattern.split('; '):
            addr, line = ins[addr]
            check(line == expected, f'{first:#x}: {line} != {expected}')
            actual.append(line)
        if report:
            print(hex(first), '; '.join(actual))

    block(0x142f371, 'mov r14, rsi; mov rbx, rdi')
    block(0x142f6a3, 'mov rdi, rsp; mov rsi, r14; call 0x14304b0; mov r13, qword ptr [rsp]')
    block(0x142f6c6, 'test r13, r13; je 0x142f8fb')
    block(0x142f6e8, 'mov rdi, rsp; mov rsi, r14; call 0x1430990')
    block(0x1430aaf, 'mov qword ptr [rsp + 0x10], rdi')
    block(0x1430b69, 'sub r15, rdx; jb 0x1431062; lea rax, [r14 + rdx]; '
          'mov qword ptr [rsi], rax; mov qword ptr [rsi + 8], r15')
    block(0x1430c48, 'dec rdx; add bl, 0x40; movzx ecx, bl; cmp rdx, rcx; jb 0x1431232')
    block(0x1430c82, 'lea rax, [rdx - 1]; lea r8, [r14 + 1]; and r15d, 0x7f; '
          'cmp r15, 1; je 0x14311e7; mov rsi, rax; sub rsi, r15; jb 0x1431203; '
          'cmp r15b, 0x14; jne 0x14312ab; mov qword ptr [rsp + 0x78], rcx; '
          'mov qword ptr [rsp + 0xb8], rdx')
    block(0x1430d39, 'mov rbx, rsi; jae 0x1430dd8')
    block(0x1430dd8, 'dec rbx; add r12b, 0x40; movzx edx, r12b; sub rbx, rdx; '
          'jb 0x143122b; mov qword ptr [rsp + 0x80], rbx; lea r14, [r8 + rdx]; '
          'inc r14; test rdx, rdx; je 0x1430f02')
    block(0x1430ea4, 'cmp r13b, 0x20; jne 0x1431290')
    block(0x1430f02, 'mov r15d, 1; xor r12d, r12d; xor r13d, r13d; jmp 0x1430f1a')
    block(0x1430f40, 'mov rax, qword ptr [rsp + 0xb8]; sub rax, qword ptr [rsp + 0x80]; '
          'jb 0x1431398; mov rcx, qword ptr [rsp + 0x78]; cmp rax, rcx; jne 0x1431318')
    block(0x1431318, 'mov r14, rax; movabs rbx, 0xffffff0000000000; and rbx, rcx; '
          'mov ebp, 8; test r13, r13; je 0x1431344; shl r13, 5; mov rdi, r15; '
          'mov rsi, r13; xor edx, edx; call qword ptr [rip + 0x50ae15c]; '
          'mov qword ptr [rsp + 0x18], r14; mov r12, qword ptr [rsp + 0x78]; jmp 0x14312b0')
    block(0x14312b0, 'mov r8, rbx; movabs rax, 0xffffffffff; and rax, r12; or rax, r8; '
          'mov r12, rax; mov rdi, qword ptr [rsp + 0x10]; mov rax, qword ptr [rsp + 0x18]; '
          'jmp 0x14309e2')
    block(0x14309e2, 'mov qword ptr [rdi + 8], rbp; mov qword ptr [rdi + 0x10], r12; '
          'mov qword ptr [rdi + 0x18], rax; mov qword ptr [rdi], 1')
    block(0x143103f, 'mov rax, qword ptr [rsp + 0x50]; mov qword ptr [rdi + 0x18], rax; '
          'movups xmm0, xmmword ptr [rsp + 0x40]; movups xmmword ptr [rdi + 8], xmm0; '
          'mov qword ptr [rdi], 0')
    block(0x142f6f3, 'mov eax, dword ptr [rsp]; mov rcx, qword ptr [rsp + 0x18]; '
          'movups xmm0, xmmword ptr [rsp + 8]; movaps xmmword ptr [rsp + 0x80], xmm0; '
          'mov qword ptr [rsp + 0x90], rcx; cmp eax, 1; mov rcx, qword ptr [rsp + 0x38]; '
          'jne 0x142f911; mov rax, qword ptr [rsp + 0x90]; mov qword ptr [rbx + 0x10], rax; '
          'movaps xmm0, xmmword ptr [rsp + 0x80]; movups xmmword ptr [rbx], xmm0; '
          'movabs rax, 0x8000000000000000; mov qword ptr [rbx + 0x68], rax; '
          'lea rdi, [rsp + 0x58]; mov rsi, qword ptr [rsp + 0x48]; '
          'mov rdx, qword ptr [rsp + 0x50]; call qword ptr [r13 + 0x20]; jmp 0x142f4aa')
    block(0x142f911, 'mov rax, qword ptr [rsp + 0x90]; mov qword ptr [rbx + 0x78], rax; '
          'movaps xmm0, xmmword ptr [rsp + 0x80]; movups xmmword ptr [rbx + 0x68], xmm0')


def main():
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        check(sha(stream.read()) == NODE, 'node')
        print('node115', NODE)
        sources()
        stream.seek(0)
        raw = bodies(ELFFile(stream))
    trace(raw, True)
    for start, address, bit in [(DECODER, 0x1430f5f, 1), (CALLER, 0x142f729, 8)]:
        changed = bytearray(raw[start])
        changed[address-start] ^= bit
        try:
            trace({**raw, start: bytes(changed)})
        except ValueError as error:
            print(f'rejected {address:#x} xor {bit:#x}', error)
        else:
            raise AssertionError('mutation survived')
    print('PASS')


if __name__ == '__main__':
    main()
