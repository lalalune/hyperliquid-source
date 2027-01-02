"""Static #115 checks and comparison against an independently compiled Rust reader."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
from subprocess import check_call, check_output
from tempfile import TemporaryDirectory

import capstone as cs

if not __debug__:
    raise RuntimeError("run without -O")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / 'src/node115-u32-varint/src/lib.rs'
NODE = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha256(NODE).hexdigest() == DIGEST
print(HERE.name, DIGEST, 'capstone', cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
# Pinned ELF .eh_frame uses PC-relative signed dwords, .text VA = file + 4096.
for addr, size, fde in [(0x2cd79c0, 243, 0xd8bc2c), (0x5821150, 243, 0xf9c404),
                        (0x5822490, 293, 0xf9c6ac), (0x5822700, 14, 0xf9c728)]:
    cie, delta, length = unpack_from('<IiI', NODE, fde + 4)
    assert fde + 4 - cie == 0xca6ed8
    assert (fde + 8 + delta, length) == (addr, size)
    body = NODE[addr-4096:addr-4096+size]
    ins = list(decoder.disasm(body, addr))
    assert sum(i.size for i in ins) == size
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in starts
        code[i.address] = i
    print('FDE', hex(fde), hex(addr), size, sha256(body).hexdigest())


def expect(addr, *lines):
    if not lines:
        raise ValueError("expect requires at least one line")
    for line in lines:
        i = code[addr]
        actual = (i.mnemonic + ' ' + i.op_str).strip()
        assert actual == line, (hex(addr), actual, line)
        print(hex(addr), i.bytes.hex(), actual)
        addr += i.size


def rip(addr):
    i = code[addr]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return addr + i.size + i.disp


rela = {slot: target for slot, kind, target in
        iter_unpack('<QQq', NODE[0x6be8:0x6be8+0x163cc8]) if kind == 8}
for base in (0x2cd79c0, 0x5821150):
    expect(base + 45, 'cmp rax, 4', f'jbe {base+151:#x}')
    expect(base + 151, 'add rsi, 0x10', 'mov rbx, rdi', 'xor edx, edx')
    call = base + 160
    assert code[call].mnemonic == 'call' and rela[rip(call)] == 0x5822490
    print(hex(call), code[call].bytes.hex(), 'call via', hex(rip(call)), '-> 0x5822490')

expect(0x5822491, 'mov rax, qword ptr [rsi + 8]', 'test rax, rax', 'je 0x58224c5',
       'mov rcx, qword ptr [rsi]', 'lea r9, [rcx + 1]', 'lea r10, [rax - 1]',
       'movzx r8d, byte ptr [rcx]', 'mov qword ptr [rsi], r9',
       'mov qword ptr [rsi + 8], r10', 'cmp r8d, 0xfb', 'jae 0x58224d5',
       'mov dword ptr [rdi + 4], r8d', 'mov byte ptr [rdi], 0x12')
expect(0x58224c5, 'mov byte ptr [rdi], 0', 'mov qword ptr [rdi + 8], 1')
expect(0x58224d5, 'add r8d, 0xffffff05', 'cmp r8d, 3', 'ja 0x582259d')
expect(0x58224ed, 'movsxd r8, dword ptr [r9 + r8*4]', 'add r8, r9', 'jmp r8')
table = rip(0x58224e6)
assert table == 0x935c14


def dispatch(data):
    dest = tuple(table + off for off in unpack_from('<4i', data))
    if dest != (0x58224f7, 0x5822504, 0x5822585, 0x582256d):
        raise ValueError(tuple(map(hex, dest)))
    return dest


raw = NODE[table:table+16]
arms = dispatch(raw) + (0x582259d,)
print(hex(table), raw.hex(), *map(hex, arms))
try:
    dispatch(raw[4:8] + raw[:4] + raw[8:])
except ValueError as err:
    print('rejected swapped 251/252 target entries', err)
else:
    raise AssertionError('accepted corrupt dispatch')

expect(arms[0], 'cmp rax, 3', 'jae 0x582251e', 'mov ecx, 3', 'jmp 0x582250f')
expect(arms[1], 'cmp rax, 5', 'jae 0x5822544', 'mov ecx, 5', 'sub rcx, rax',
       'mov byte ptr [rdi], 0', 'mov qword ptr [rdi + 8], rcx')
expect(0x582251e, 'movzx r8d, word ptr [rcx + 1]', 'add rcx, 3',
       'mov qword ptr [rsi], rcx', 'mov ecx, r8d', 'rol cx, 8', 'add rax, -3',
       'test dl, dl', 'cmove ecx, r8d', 'mov qword ptr [rsi + 8], rax',
       'movzx eax, cx', 'jmp 0x5822562')
expect(0x5822544, 'add rax, -5', 'mov r8d, dword ptr [rcx + 1]', 'add rcx, 5',
       'mov qword ptr [rsi], rcx', 'mov qword ptr [rsi + 8], rax', 'mov eax, r8d',
       'bswap eax', 'test dl, dl', 'cmove eax, r8d', 'mov dword ptr [rdi + 4], eax',
       'mov byte ptr [rdi], 0x12')
for arm, found in zip(arms[2:], (3, 4, 12)):
    expect(arm, 'mov rbx, rdi', 'mov esi, 2', f'mov edx, {found if found < 10 else hex(found)}')
    assert code[arm+13].mnemonic == 'call' and rela[rip(arm+13)] == 0x5822700
expect(0x5822703, 'mov byte ptr [rdi], 3', 'mov byte ptr [rdi + 1], sil',
       'mov byte ptr [rdi + 2], dl', 'ret')


def expected(marker, length, flag):
    if length == 0:
        return 0, 0, 1
    if marker < 251:
        return 18, 1, marker
    arm = arms[marker-251]
    if marker >= 253:
        return 3, 1, code[arm+8].operands[1].imm
    required = code[arm].operands[1].imm
    if length < required:
        return 0, 1, required-length
    payload = bytes.fromhex('812345fe')[:required-1]
    return 18, required, int.from_bytes(payload, 'big' if flag else 'little')


rust = ['rustc', '+1.95.0']
print(check_output(rust + ['-V'], text=True).strip(), 'lib.rs', sha256(SOURCE.read_bytes()).hexdigest())
(ROOT / 'work').mkdir(exist_ok=True)
with TemporaryDirectory(dir=ROOT / 'work') as scratch:
    opts = rust + ['--edition=2024', '-O']
    check_call(opts + ['--crate-type=rlib', '--crate-name=node115_u32_varint', SOURCE], cwd=scratch)
    check_call(opts + [HERE / 'probe.rs', '--extern', 'node115_u32_varint=libnode115_u32_varint.rlib'], cwd=scratch)
    rows = check_output([Path(scratch) / 'probe'])
offset = 0
for marker in range(256):
    for length in range(7):
        for flag in range(256):
            tag, advance, value = expected(marker, length, flag)
            want = pack('<BBBI', tag, advance, length-advance, value)
            assert rows[offset:offset+7] == want, (marker, length, flag, rows[offset:offset+7], want)
            offset += 7
assert offset == len(rows)
print('slow rows', offset//7, 'mismatches 0 sha256', sha256(rows).hexdigest())
