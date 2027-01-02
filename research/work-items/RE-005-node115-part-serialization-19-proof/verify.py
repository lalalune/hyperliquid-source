"""Static #115 request caller proof. Run from repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
from subprocess import run
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
data = Path('artifacts/node/115/hl-node').read_bytes()
if sha256(data).hexdigest() != SHA:
    raise ValueError('wrong node')
if not __debug__:
    raise RuntimeError('assertions required')
print('RE-005 #3907', SHA, 'capstone', cs.__version__)
elf = ELFFile(BytesIO(data))
text = elf.get_section_by_name('.text')
frame = elf.get_section_by_name('.eh_frame')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(fde, start, end):
    # #115 .eh_frame pcrel sdata4 initial_location and 32-bit extent.
    size, cie, delta, extent = unpack_from('<IIiI', data, fde)
    assert frame['sh_offset'] <= fde + 4 - cie < fde
    assert fde + 4 + size <= frame['sh_offset'] + frame['sh_size']
    assert fde + 8 + frame['sh_addr'] - frame['sh_offset'] + delta == start
    assert start + extent == end
    offset = start - text['sh_addr'] + text['sh_offset']
    ins = {i.address: i for i in md.disasm(data[offset:offset+extent], start)}
    assert sum(i.size for i in ins.values()) == extent
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print(f'FDE {fde:#x} {start:#x}..{end:#x} {len(ins)} instructions')
    return ins


def calls(ins, target):
    if not ins:
        raise ValueError("calls requires at least one instruction")
    hits = [a for a, i in ins.items() if i.mnemonic == 'call'
            and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == target]
    print('calls', *map(hex, hits), '->', hex(target))
    return hits


caller = body(0x1304100, 0x4e4a1e0, 0x4e4a738)
parent = body(0xfc6088, 0x5aac6a0, 0x5aac7b7)
assert calls(parent, 0x5821150) == [0x5aac6b2]
assert calls(parent, 0x5821250) == [0x5aac726, 0x5aac73e]
sites = calls(caller, 0x5aac6a0)
assert sites == [0x4e4a2bd, 0x4e4a3c5, 0x4e4a560]


def asm(i):
    return i.mnemonic + ' ' + i.op_str


def check(ins, log):
    def expect(a, line):
        i = ins[a]
        assert asm(i) == line, (hex(a), asm(i), line)
        if log:
            print(f'{a:x} {i.bytes.hex()} {line}')

    expect(0x4e4a1f1, "test edx, edx")
    expect(0x4e4a1f9, "mov r13, qword ptr [rsi]")
    expect(0x4e4a1fc, "mov r15, qword ptr [rsi + 8]")
    expect(0x4e4a200, "mov rbp, qword ptr [rsi + 0x10]")
    expect(0x4e4a284, "mov rax, qword ptr [rsi]")
    expect(0x4e4a287, "mov r14, qword ptr [rsi + 8]")
    expect(0x4e4a28b, "mov rcx, qword ptr [rsi + 0x10]")
    expect(0x4e4a28f, "mov rcx, qword ptr [rcx]")
    expect(0x4e4a396, "mov rax, qword ptr [rbp]")
    expect(0x4e4a531, "mov rax, qword ptr [rbp]")
    expect(0x4e4a1f3, 'je 0x4e4a284')
    expect(0x4e4a232, 'je 0x4e4a396')
    expect(0x4e4a51f, 'je 0x4e4a6ae')
    for n, c in enumerate(sites):
        length, limit = ('r15', 'rax') if n else ('r14', 'rcx')
        ptr = 'r13' if n else 'rax'
        expect(c-43, f'mov qword ptr [rsp + 0x40], {ptr}')
        expect(c-38, f'mov qword ptr [rsp + 0x48], {length}')
        expect(c-33, 'mov qword ptr [rsp + 0x30], 1')
        expect(c-24, f'mov qword ptr [rsp + 0x38], {limit}')
        expect(c-19, 'mov qword ptr [rsp + 0x50], 0')
        expect(c-10, 'lea rdi, [rsp + 0x10]')
        expect(c-5, 'lea rsi, [rsp + 0x30]')
        expect(c+5, 'movzx ecx, byte ptr [rsp + 0x10]')
        expect(c+10, 'cmp cl, 0x12')
        expect(c+13, f'jne {c+115:#x}')
        expect(c+15, f'sub {length}, qword ptr [rsp + 0x48]')
        expect(c+20, 'jb 0x4e4a6f7' if n == 2 else 'jb 0x4e4a6de')
        expect(c+67, 'mov byte ptr [rbx], 0x12')
        expect(c+98, 'mov edx, 1')
        expect(c+103, 'mov ecx, 0x28')
        expect(c+108, 'mov esi, 0x18')
        merge = c+204
        expect(c+113, f'jmp {merge:#x}')
        expect(c+157, f'mov {length}, qword ptr [rsp + 0x28]')
        expect(c+162, 'mov byte ptr [rbx], cl')
        expect(merge-12, 'mov ecx, 0x18')
        expect(merge-7, 'mov esi, 0x10')
        expect(merge-2, 'xor edx, edx')
        expect(merge, 'mov qword ptr [rbx + rsi], rax')
        expect(merge+4, f'mov qword ptr [rbx + rcx], {length}')
        if not n:
            expect(merge+8, 'jmp 0x4e4a499')
        expect(merge+8 if n else 0x4e4a499, 'mov qword ptr [rbx + 0x20], rdx')
        # Compare all intervening result-copy instructions, including fallthrough.
        def block(site):
            return [(a-site, asm(i).replace('r15', 'r14')) for a, i in ins.items()
                    if 26 <= a-site < 113 or 115 <= a-site < 212]
        assert block(c) == block(sites[0])


check(caller, True)
# Flip JNE to JE on the third error split, retaining a valid instruction/target.
a = sites[2] + 13
bad = bytearray(caller[a].bytes)
bad[0] ^= 1
changed = next(md.disasm(bytes(bad), a))
assert changed.mnemonic == 'je'
try:
    check({**caller, a: changed}, False)
except AssertionError as err:
    assert err.args[0][0] == hex(a)
    print('rejected mutation', err)
else:
    raise AssertionError('accepted reversed error branch')

for cmd in ([sys.executable, 'tools/gossip_rpc_request.py'],
            ['cargo', '+1.95.0', 'test', '--offline', '--locked', '-j2',
             '--target-dir', 'work/part19', '--manifest-path',
             'src/node115-gossip-rpc-request/limited/Cargo.toml', '--all-targets'],
            ['cargo', '+1.95.0', 'test', '--offline', '--locked', '-j2',
             '--target-dir', 'work/part19', '--manifest-path',
             'src/node115-gossip-rpc-request/Cargo.toml', '--all-targets']):
    print('$', *cmd, flush=True)
    run(cmd, check=True)

# cargo test --all-targets may only emit the test harness in deps/.
# Build the independent prefix probe explicitly for a clean replay.
run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-j2',
     '--target-dir', 'work/part19', '--manifest-path',
     'src/node115-gossip-rpc-request/Cargo.toml',
     '--bin', 'gossip-request-probe'], check=True)

# Send only input columns to the real Rust prefix probe.
rows = Path('src/node115-gossip-rpc-request/cases.tsv').read_text().splitlines()
inputs, expected = zip(*(row.rsplit('\t', 1) for row in rows))
probe = run(['work/part19/debug/gossip-request-probe'], check=True, text=True,
            input='\n'.join(inputs) + '\n', stdout=-1)
actual = probe.stdout.splitlines()
assert len(actual) == len(expected)
for row, got, want in zip(inputs, actual, expected):
    assert got == want, (row, got, want)
print('Rust prefix probe rows matched:', len(actual))
