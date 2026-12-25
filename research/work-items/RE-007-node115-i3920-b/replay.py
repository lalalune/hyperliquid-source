"""Static fee reader checks. Run from repository root with python3."""
from pathlib import Path
import hashlib
import struct
import subprocess
import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path('artifacts/node/115/hl-node')
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-007 #3920 node115', digest, 'python3', packet.relative_to(Path.cwd()) / 'replay.py')
file = target.open('rb')
elf = ELFFile(file)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# Fee, enum, singleton map visitor, any_inner, visit_bytes, visit_str
chains = [
    (0x18e3840, 0x17b9710, 0x2864fe0, 0x1bcd1a0, 0x2868470, 0x28685e0),
    (0x31f61b0, 0x2f36ce0, 0x3bcd3a0, 0x33b7e40, 0x3bcf4c0, 0x3bcf630),
    (0x48e4bc0, 0x478b870, 0x59fbd10, 0x4b92720, 0x59fdb30, 0x59fdca0),
]
starts = set().union(*chains)
bounds = {}
with open('work/index/node-115-fde.tsv') as index:
    next(index)
    for line in index:
        lo, hi, _, section, *_ = line.split()
        a = int(lo, 16)
        if a in starts:
            assert section == '.text' and a not in bounds
            bounds[a] = int(hi, 16)

def read(a, n):
    file.seek(next(elf.address_offsets(a, n)))
    return file.read(n)

def decode(a, n, change=None):
    buf = bytearray(read(a, n))
    if change:
        index, bit = change
        buf[index] ^= bit
    code = {i.address-a: i for i in md.disasm(buf, a)}
    assert sum(i.size for i in code.values()) == n
    return code

def expect(code, off, *ops):
    for op in ops:
        i = code[off]
        actual = (i.mnemonic + ' ' + i.op_str).strip()
        assert actual == op, (hex(i.address), actual, op)
        off += i.size

def edge(code, off, dest):
    expect(code, off, f'call {dest:#x}')

def branch(code, off, kind, to):
    expect(code, off, f'{kind} {code[to].address:#x}')

def leaf_words(b, s):
    # Decode the byte comparisons, following the three success paths.
    expect(b, 7, 'mov rax, rdi', 'cmp rdx, 7')
    branch(b, 14, 'jne', 0x6e)
    expect(b, 16, 'movzx ecx, byte ptr [rsi]')
    branch(b, 0x16, 'je', 0xb0)
    expect(b, 0x6e, 'cmp rdx, 8')
    branch(b, 0x72, 'jne', 0xe1)
    def guard(off, operand, dest=0xe1):
        item = b[off]
        assert item.mnemonic == 'cmp' and item.op_str.split(',')[0] == operand
        jump = off + item.size
        branch(b, jump, 'jne', dest)
        return item.operands[1].imm, jump + b[jump].size
    def word(off, prefix, length):
        out = bytearray(prefix)
        while len(out) < length:
            mem = '[rsi]' if not out else f'[rsi + {len(out)}]'
            v, off = guard(off, 'byte ptr ' + mem)
            out.append(v)
        return bytes(out), tag(b, off, 'rax')
    def tag(code, off, reg):
        value = code[off].operands[1].imm
        expect(code, off, f'mov word ptr [{reg}], {hex(value) if value > 9 else value}')
        assert value & 255 == 9
        return value >> 8
    first, tail = guard(0x1c, 'ecx')
    other = b[0x13].operands[1].imm
    expect(b, 0x13, f'cmp ecx, {other:#x}')
    byte_rows = dict([word(tail, [first], 7), word(0xb0, [other], 7), word(0x74, [], 8)])
    # String matcher uses overlapping dwords at offsets 0 and 3.
    expect(s, 0, 'cmp rdx, 8')
    branch(s, 4, 'je', 0x3b)
    expect(s, 6, 'cmp rdx, 7')
    branch(s, 10, 'jne', 0x53)
    def pair(off):
        x = s[off].operands[1].imm
        y = s[off+7].operands[1].imm
        expect(s, off, f'mov eax, {x:#x}', 'xor eax, dword ptr [rsi]',
               f'mov ecx, {y:#x}', 'xor ecx, dword ptr [rsi + 3]', 'or ecx, eax')
        assert x >> 24 == y & 255
        return x.to_bytes(4, 'little')[:3] + y.to_bytes(4, 'little')
    branch(s, 0x1d, 'je', 0x6e)
    branch(s, 0x30, 'jne', 0x53)
    full = s[0x3b].operands[1].imm
    expect(s, 0x3b, f'movabs rax, {full:#x}', 'cmp qword ptr [rsi], rax')
    branch(s, 0x48, 'jne', 0x53)
    strings = {pair(12): tag(s, 0x6e, 'rdi'), pair(0x1f): tag(s, 0x32, 'rdi'),
               full.to_bytes(8, 'little'): tag(s, 0x4a, 'rdi')}
    assert strings == byte_rows and sorted(strings.values()) == [0, 1, 2], (strings, byte_rows)
    return strings

def trace(row):
    a, e, v, h, b, s = row
    sizes = [4847, 580 if e == 0x2f36ce0 else 537, 452, 1769, 361, 119]
    assert [bounds[x]-x for x in row] == sizes
    fee, enum, unit, inner, raw, string = [decode(x, n) for x, n in zip(row, sizes)]
    print('FDE', ' '.join(f'{x:#x}+{n}' for x, n in zip(row, sizes)))
    expect(fee, 0x564, 'cmp word ptr [rax], 0x6d67', 'sete cl', 'mov al, 2', 'sub al, cl')
    branch(fee, 0x570, 'jmp', 0x703)
    branch(fee, 0x70a, 'jne', 0x241)
    expect(fee, 0x244, 'cmp eax, 1')
    expect(fee, 0x24d, 'cmp r14b, 3')
    branch(fee, 0x251, 'jne', 0x1187)
    duplicate = fee[0x118a]
    assert read(duplicate.address+duplicate.size+duplicate.disp, 2) == b'gm'
    expect(fee, 0x257, 'mov rdi, rsp', 'mov r15, rsi')
    edge(fee, 605, e)
    expect(fee, 610, 'movzx eax, byte ptr [rsp]', 'movzx r14d, byte ptr [rsp + 1]', 'cmp al, 9')
    branch(fee, 0x26e, 'je', 0x16b)
    branch(fee, 0x274, 'jmp', 0x112d)
    expect(fee, 0xc9a, 'cmp r14b, 3')
    branch(fee, 0xc9e, 'je', 0x10c3)
    loc = fee[0x10cf]
    assert read(loc.address+loc.size+loc.disp, 2) == b'gm'
    expect(fee, 0xca4, 'movsd qword ptr [rsp + 0xb0], xmm0',
           'mov byte ptr [rsp + 0xb8], r14b', 'mov byte ptr [rsp + 0xa8], 9')
    expect(fee, 0xe51, 'mov rdi, rsp', 'mov rsi, r14')
    edge(fee, 3671, e)
    expect(fee, 3676, 'movzx ecx, byte ptr [rsp]', 'movzx eax, byte ptr [rsp + 1]', 'cmp cl, 9')
    branch(fee, 0xe68, 'jne', 0xf24)
    expect(fee, 0xe6e, 'lea r12d, [r15 - 2]', 'cmp al, 3')
    expect(fee, 0xee7, 'movsd qword ptr [rsp + 0x48], xmm0',
           'mov byte ptr [rsp + 0x50], al', 'mov byte ptr [rsp + 0x40], 9')
    expect(fee, 0xf17, 'movdqu xmmword ptr [rbx + 0x10], xmm1', 'movups xmmword ptr [rbx], xmm0')
    direct, mapped = (0xce, 0x215) if sizes[1] == 580 else (0x13b, 0xd6)
    expect(enum, direct-5, 'mov edx, 1')
    edge(enum, direct, h)
    if sizes[1] == 580:
        expect(enum, 0x47, 'cmp cl, 0x80')
        branch(enum, 0x4a, 'je', 0x206)
        expect(enum, 0x206, 'movzx eax, al', 'cmp eax, 1')
        branch(enum, 0x20c, 'jne', 0x1af)
        slot, fail, zero, one, two = 0x18, 0x109, 0x1b7, 0xf6, 0x1c3
    else:
        expect(enum, 0x53, 'cmp ecx, 0x80')
        branch(enum, 0x59, 'jne', 0x82)
        expect(enum, 0x5b, 'movzx eax, al', 'cmp eax, 1')
        branch(enum, 0x61, 'je', 0xcf)
        slot, fail, zero, one, two = 8, 0x16b, 0x1cb, 0x15f, 0x1eb
    pos = direct+5
    def disp(n):
        return str(n) if n < 10 else hex(n)
    expect(enum, pos, f'movzx ecx, byte ptr [rsp + {disp(slot)}]',
           f'movzx eax, byte ptr [rsp + {disp(slot+1)}]', 'cmp cl, 9')
    branch(enum, pos+13, 'jne', fail)
    expect(enum, pos+15, 'movzx eax, al', 'test eax, eax')
    branch(enum, pos+20, 'je', zero)
    expect(enum, one-9, 'cmp eax, 1')
    branch(enum, one-6, 'jne', two)
    for off, val in [(zero, '9'), (one, '0x109'), (two, '0x209')]:
        expect(enum, off, 'mov word ptr [rbx], ' + val)
    expect(enum, mapped-7, 'mov byte ptr [rsi + 0x20], 1', 'mov rdi, rbx')
    edge(enum, mapped, v)
    expect(unit, 0x12, 'mov edx, 1')
    edge(unit, 0x17, h)
    expect(unit, 0x1c, 'movzx ecx, byte ptr [rsp + 8]', 'movzx eax, byte ptr [rsp + 9]', 'cmp cl, 9')
    branch(unit, 0x29, 'jne', 0xb3)
    branch(unit, 0x34, 'je', 0xec)
    branch(unit, 0x3d, 'jne', 0x13d)
    for off, result in [(0xa9, '0x109'), (0x136, '9'), (0x1bd, '0x209')]:
        expect(unit, off-(18 if off == 0xa9 else 10), 'cmp sil, 0xc0')
        branch(unit, off-(6 if off == 0xa9 else 2), 'jne', 0x16a)
        expect(unit, off, 'mov word ptr [rbx], ' + result)
    expect(unit, 0x168, 'xor eax, eax', 'mov byte ptr [rbx], al')
    lea = inner[0x81]
    table = lea.address + lea.size + lea.disp
    expect(inner, 0x88, 'movsxd r10, dword ptr [rcx + r9*4]', 'add r10, rcx', 'jmp r10')
    for marker, dest in [(0xa0, 0x25a), (0xc4, 0x28e)]:
        assert table + struct.unpack('<i', read(table+4*marker, 4))[0] == h+dest
    branch(inner, 0x262, 'jmp', 0x45b)
    branch(inner, 0x2ac, 'jmp', 0x3fd)
    expect(inner, 0x410, 'test dl, dl')
    edge(inner, 0x421, b)
    expect(inner, 0x49a, 'cmp dword ptr [rsp], 1')
    branch(inner, 0x49e, 'jne', 0x4c9)
    edge(inner, 0x4ab, b)
    edge(inner, 0x4d6, s)
    words = leaf_words(raw, string)
    print('calls', *(hex(x) for x in [a+605, a+3671, e+direct, e+mapped, v+23, h+0x421, h+0x4ab, h+0x4d6]), words)
    return words

results = [trace(row) for row in chains]
assert results[0] == results[1] == results[2]

# Mutate scratch bytes only. No target code is loaded for execution.
def reject(label, check):
    try:
        check()
    except AssertionError as err:
        print('detected', label, str(err))
    else:
        raise AssertionError('undetected ' + label)

a, e, v, h, b, s = chains[1]
reject('rel32', lambda: edge(decode(a, 4847, (606, 1)), 605, e))
reject('result offset', lambda: expect(decode(a, 4847, (0xe64, 1)), 0xe60,
                                     'movzx eax, byte ptr [rsp + 1]'))
reject('disabled tag', lambda: leaf_words(decode(b, 361), decode(s, 119, (0x4e, 1))))
reject('blocked comparison', lambda: leaf_words(decode(b, 361, (0xb3, 1)), decode(s, 119)))

build = Path('work/i3920b')
subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-j2',
                '--target-dir', build, '--manifest-path', packet/'Cargo.toml'], check=True)
cases = {}
for key, tag in results[0].items():
    for form in [bytes([0xa0+len(key)]), bytes([0xc4, len(key)])]:
        name = form + key
        values = [(name, tag), (b'\x81'+name+b'\xc0', tag),
                  (b'\x81'+name, None), (b'\x81'+name+b'\x00', None)]
        for i in range(len(key)):
            values.append((form+key[:i]+bytes([key[i]^1])+key[i+1:], None))
        for value, expected in values:
            fs = bytes.fromhex('cb3fe0000000000000')
            for wire in [b'\x92'+fs+value, b'\x82\xa2gm'+value+b'\xa2fs'+fs]:
                cases[wire.hex()] = 'reject' if expected is None else f'3fe0000000000000 {expected}'
out = subprocess.run([build/'debug/fee'], input='\n'.join(cases)+'\n', text=True,
                     stdout=subprocess.PIPE, check=True).stdout.splitlines()
for (wire, expected), result in zip(cases.items(), out, strict=True):
    assert result == expected, (wire, expected, result)
    if result != 'reject':
        print(wire, result)
print('Rust cases', len(out), 'reject', out.count('reject'), 'mismatches 0')
