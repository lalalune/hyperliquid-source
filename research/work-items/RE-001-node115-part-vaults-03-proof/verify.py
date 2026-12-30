"""Run at repository root. Static ELF reads and independently built Rust only."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x2bdd3b0
CALLERS = [BASE, 0x54a45a0, 0x54a4cb0]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, what):
    if not ok:
        raise ValueError(what)


def decode(raw, start):
    body = {i.address: i for i in md.disasm(raw, start)}
    require(sum(i.size for i in body.values()) == len(raw), 'decode gap')
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body,
                    f'nonlocal or misaligned branch at {i.address:x}')
    return body


def dest(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    require(i.reg_name(op.mem.base) == 'rip', i)
    return i.address + i.size + op.mem.disp


def instruction(i):
    return i.mnemonic + ' ' + i.op_str


def ring(body, delta, shift, helper):
    # Check every instruction in the rank translation, including branch destinations.
    spec = f"""test al, 1
jne {0x2bdd74d+delta:#x}
cmp rdx, qword ptr [rbp + {0xa30+shift:#x}]
jae {0x2bdd74d+delta:#x}
add rdx, qword ptr [rbp + {0xa28+shift:#x}]
xor eax, eax
cmp rdx, r12
cmovae rax, r12
sub rdx, rax
mov rax, qword ptr [rbp + {0xa20+shift:#x}]
imul rcx, rdx, 0xd0
lea rbp, [rax + rcx]
add rbp, 0x18
cmp dword ptr [rbp], 2
mov eax, 0x81
mov ecx, 0x18
cmove ecx, eax
mov word ptr [r14], cx"""
    require(dest(body[0x2bdd6f3+delta]) == helper, 'creator helper')
    actual = [instruction(i) for a, i in body.items()
              if 0x2bdd6f8 <= a-delta < 0x2bdd743]
    require(actual == spec.splitlines(), 'rank translation')


def compare(body, reference, k):
    delta = CALLERS[k] - BASE
    shift = 0xb70 if k == 1 else 0
    helper = [0x24cd450, 0x57f8ff0, 0x57f8ff0][k]
    continuation = [0x2c3c800, 0x5591200, 0x558f9e0][k]
    ring(body, delta, shift, helper)
    # Compare through the handoff. Accept only enumerated layout/call differences.
    for a, i in reference.items():
        if a > 0x2bdd9ac:
            break
        j = body[a+delta]
        require(i.mnemonic == j.mnemonic and i.size == j.size, j)
        if i.mnemonic == 'call':
            target = {0x2bdd6f3: helper, 0x2bdd9ac: continuation}.get(a, dest(i))
            require(dest(j) == target, j)
        elif a in (0x2bdd3c9, 0x2bdd5e7, 0x2bdd5ff, 0x2bdd619, 0x2bdd6e4,
                   0x2bdd6fc, 0x2bdd705, 0x2bdd718, 0x2bdd765, 0x2bdd77a):
            disp = i.disp
            require(j.op_str == i.op_str.replace(hex(disp), hex(disp+shift)), j)
        elif a == 0x2bdd752:
            require(i.address+i.disp == j.address+j.disp and i.bytes[:2] == j.bytes[:2], j)
        else:
            require(i.bytes == j.bytes, j)
    for a, target in [(0x2bdd46e, 0x64e7878), (0x2bdd821, 0x4717440),
                      (0x2bdd85f, 0x3ee6740), (0x2bdd8af, 0x64e7880)]:
        require(dest(body[a+delta]) == target, hex(a))
    print(f'{CALLERS[k]:#x} layout +{shift:#x} derive @{0x2bdd46e+delta:#x} '
          f'creator {helper:#x} spot @{0x2bdd8af+delta:#x} handoff {continuation:#x}', flush=True)


def static():
    print('RE-001 #3925 part-vaults-03 node #115', SHA, 'capstone', cs.__version__, flush=True)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        eh = elf.get_section_by_name('.eh_frame')
        rela = elf.get_section_by_name('.rela.dyn')
        slots = {a: x for a, t, x in struct.iter_unpack('<QQq', rela.data())
                 if t == 8 and a in (0x64e7878, 0x64e7880)}
        require(slots == {0x64e7878: 0x46dba10, 0x64e7880: 0x3bfcf60}, slots)
        print('RELATIVE', [(hex(a), hex(x)) for a, x in slots.items()], flush=True)
        bodies = {}
        for start, size, va in [(BASE,1794,0x118831c), (CALLERS[1],1794,0x13537b8),
                                (CALLERS[2],1794,0x135380c), (0x3bfcf60,178,0xe4fbf8),
                                (0x3ee6740,316,0xe6eefc), (0x3ee69c0,300,0xe6ef5c)]:
            f.seek(eh['sh_offset'] + va - eh['sh_addr'])
            length, back, rel, span = struct.unpack('<IIiI', f.read(16))
            cie = va+4-back
            f.seek(eh['sh_offset'] + cie - eh['sh_addr'])
            # These two CIEs both encode PC-relative signed 32-bit starts.
            prefix = f.read(25)
            encoding = {0x103d604: 24, 0xca6ed8: 16}[cie]
            require(prefix[encoding] == 0x1b and length >= 12 and
                    (va+8+rel, span) == (start, size), 'FDE')
            f.seek(text['sh_offset'] + start - text['sh_addr'])
            raw = f.read(size)
            bodies[start] = decode(raw, start)
            print(f'FDE {va:x} [{start:x},{start+size:x}) insns={len(bodies[start])}',
                  hashlib.sha256(raw).hexdigest(), flush=True)
            if start == BASE:
                original = raw
    ref = bodies[BASE]
    for k, start in enumerate(CALLERS):
        compare(bodies[start], ref, k)
    for a, target in [(0x2bdd6a8,0x2bdd72e), (0x2bdd748,0x2bdd566),
                      (0x2bdd7d2,0x2bdd8b9), (0x2bdd87a,0x2bdd8b9),
                      (0x2bdd8b7,0x2bdd8c9), (0x2bdd8c4,0x2bdd566)]:
        require(dest(ref[a]) == target, hex(a))
    require(dest(bodies[0x3bfcf60][0x3bfcffd]) == 0x3ee69c0, 'spot indexed')
    for body in bodies.values():
        for a, i in body.items():
            if any(lo <= a < hi for lo, hi in [
                (0x2bdd45e,0x2bdd49b),(0x2bdd5cb,0x2bdd60f),(0x2bdd69e,0x2bdd6b0),(0x2bdd6e4,0x2bdd74d),(0x2bdd7a0,0x2bdd7d8),
                (0x2bdd7fc,0x2bdd826),(0x2bdd85f,0x2bdd87c),(0x2bdd8af,0x2bdd8c9),
                (0x3bfcf69,0x3bfcfb3),(0x3bfcffd,0x3bfd008),
                (0x3ee67cb,0x3ee6809),(0x3ee6a4b,0x3ee6a80)]):
                print(f'{a:x} {i.bytes.hex()} {instruction(i)}', flush=True)
    corrupt = bytearray(original)
    off = 0x2bdd711 - BASE + 2
    require(corrupt[off] == 0x43, 'cmovae opcode')
    corrupt[off] = 0x47  # cmova: incorrect at head+index == capacity
    mutant = decode(bytes(corrupt), BASE)
    try:
        ring(mutant, 0, 0, 0x24cd450)
    except ValueError as e:
        require(str(e) == 'rank translation', e)
        print('rejected decoded cmovae -> cmova at 0x2bdd711:', e, flush=True)
    else:
        raise ValueError('mutant survived')
    return ref


def matrix(ref):
    def immediate(a):
        operand = ref[a].operands[-1]
        require(operand.type == cs.CS_OP_IMM, hex(a))
        return operand.imm

    require(instruction(ref[0x2bdd8b9]) == 'mov word ptr [r14], 0x1e', 'collision')
    modes = [2, 0x102, 0, 2, 0xffffffff]
    expected = {}
    for head in range(5):
        # Logical order by rotation, independent of Rust's conditional subtract.
        ordered = modes[head:] + modes[:head]
        for length in range(6):
            for rank in [0, 1, 2, 3, 4, 5, 2**64-1]:
                for status in (0, 1, 2, 255):
                    for hit in range(3):
                        tag = immediate(0x2bdd8b9) if hit else 0
                        if not status & immediate(0x2bdd6f8) and rank < length:
                            equal = ordered[rank] == immediate(0x2bdd72e)
                            tag = immediate(0x2bdd732 if equal else 0x2bdd737)
                        expected[head, length, rank, status, hit] = tag
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-j2',
                        '--manifest-path', 'src/node115-vault-address/probes/Cargo.toml',
                        '--target-dir', tmp], check=True)
        lib = out / 'debug/libnode115_vault_address_probes.rlib'
        exe = out / 'matrix'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', P/'matrix.rs',
                        '-L', f'dependency={out}/debug/deps', '--extern',
                        f'node115_vault_address_probes={lib}', '-o', exe], check=True)
        rows = subprocess.check_output([exe])
    for line in rows.splitlines():
        *inputs, result = map(int, line.split())
        require(result == expected.pop(tuple(inputs)), line)
    require(not expected, 'missing cases')
    print('Rust decisions', len(rows.splitlines()), 'mismatches 0 sha256',
          hashlib.sha256(rows).hexdigest(), flush=True)


if __name__ == '__main__':
    matrix(static())
