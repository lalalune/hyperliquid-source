"""Static #115 caller proof and comparison with an independently compiled Rust probe."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__:
    raise RuntimeError('run without -O')
with TARGET.open('rb') as f:
    assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA
    elf = ELFFile(f)
    assert elf['e_machine'] == 'EM_X86_64'
    sections = {}
    for name in ['.text', '.rodata', '.eh_frame']:
        section = elf.get_section_by_name(name)
        sections[name] = section['sh_addr'], section.data()
print('node115', SHA, 'capstone', capstone.__version__)


def read(name, va, size):
    base, data = sections[name]
    offset = va - base
    assert 0 <= offset <= len(data) - size
    return data[offset:offset + size]


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
for fde, start, end in [(0xd84b90, 0x2bcbbf0, 0x2bce565),
                        (0xd099b4, 0x240ad50, 0x240b16b),
                        (0xd3efe8, 0x2674b80, 0x2674e31),
                        (0xcf129c, 0x226a340, 0x226a3b0),
                        (0xd2c61c, 0x25e9f10, 0x25ea295)]:
    length, back, delta, size = struct.unpack('<IIiI', read('.eh_frame', fde, 16))
    cie = fde + 4 - back
    assert length >= 12 and cie == 0xca6ed8
    assert read('.eh_frame', cie + 8, 9) == b'\x01zR\0\x01x\x10\x01\x1b'
    assert (fde + 8 + delta, size) == (start, end - start)
    body = list(md.disasm(read('.text', start, size), start))
    assert sum(i.size for i in body) == size
    code.update((i.address, i) for i in body)
    print(f'FDE {fde:x} [{start:x},{end:x}) {size} bytes')


def show(addr, expected=None):
    i = code[addr]
    text = f'{i.mnemonic} {i.op_str}'.strip()
    print(f'{addr:x} {i.bytes.hex()} {text}')
    if expected:
        assert text == expected, (text, expected)
    return i


def rip(addr):
    i = show(addr)
    assert i.mnemonic == 'lea' and i.reg_name(i.operands[1].mem.base) == 'rip'
    return i.address + i.size + i.disp


def slot(table, index):
    return table + struct.unpack('<i', read('.rodata', table + 4 * index, 4))[0]


show(0x2bcbbf5, 'mov rax, qword ptr [rsi]')
show(0x2bcbbf8, 'sub rax, 0x86')
show(0x2bcbbfe, 'mov ecx, 0x14')
show(0x2bcbc03, 'cmovae rcx, rax')
table = rip(0x2bcbc0a)
show(0x2bcbc11, 'movsxd rcx, dword ptr [rax + rcx*4]')
show(0x2bcbc15, 'add rcx, rax')
show(0x2bcbc18, 'jmp rcx')

def dispatch(entries):
    arms = [table + delta for delta in struct.unpack('<iii', entries)]
    if arms != [0x2bcbf3b, 0x2bce326, 0x2bce0e7]:
        raise ValueError('unexpected dispatch targets ' + str(list(map(hex, arms))))
    return arms


entries = read('.rodata', table + 4 * (0xb8 - 0x86), 12)
arms = dispatch(entries)
print('b8/b9/ba', *map(hex, arms))
corrupt = bytearray(entries)
corrupt[4:8] = entries[:4]
try:
    dispatch(corrupt)
except ValueError as error:
    print('redirect b9 to b8 rejected:', error)
else:
    raise AssertionError('accepted corrupt jump table')

show(arms[1], 'add rsi, 8')
names = []
for k in range(4):
    addr = 0x2bce32a + k * 21
    ptr = rip(addr)
    off = 8 + 16 * k
    show(addr + 7, f'mov qword ptr [rsp + {hex(off) if off > 9 else off}], rax')
    length = show(addr + 12)
    assert length.mnemonic == 'mov' and length.operands[0].mem.disp == off + 8
    names.append(read('.rodata', ptr, length.operands[1].imm))
    print(hex(ptr), names[-1])
assert names == [b'Action', b'UsdClassTransfer', b'type', b'usdClassTransfer']
show(0x2bce37e, 'mov qword ptr [rsp + 0x48], rdx')
show(0x2bce383, 'lea rdx, [rsp + 8]')
show(0x2bce38b, 'call 0x240ad50')
show(0x240ad61, 'mov r15, rsi')
show(0x240ad67, 'mov r14, qword ptr [rdx + 0x40]')
for a in [0x240ad6b, 0x240ad74, 0x240ad78, 0x240ad7c, 0x240ad97]:
    show(a)
for a in sorted(code):
    if 0x240ada2 <= a <= 0x240add4:
        show(a)
assert code[0x240adaf].operands[0].imm == 0x240adcb
assert [code[a].disp for a in (0x240adb1, 0x240adb5, 0x240ada2, 0x240ada6)] == [
    0x20, 0x28, 0x30, 0x38]
for a, offset in zip([0x240ae46, 0x240ae52, 0x240ae5e, 0x240ae6a], [48, 40, 32, 24]):
    show(a, f'mov rax, qword ptr [r15 + {offset:#x}]')
    show(a + 4, 'bswap rax')
for a, op in [
    (0x240ae94, 'call 0x2631340'), (0x240aea8, 'lea rsi, [r15 + 0x41]'),
    (0x240aef8, 'call 0x2674b80'), (0x240af50, 'mov rsi, qword ptr [r15 + 8]'),
    (0x240af54, 'mov rdx, qword ptr [r15 + 0x10]'), (0x240af5b, 'call 0x25e8bf0'),
    (0x240af6a, 'movzx r13d, byte ptr [r15 + 0x40]'), (0x240af90, 'movzx edx, r13b'),
    (0x240af9a, 'call 0x226a340'), (0x226a359, 'or edi, 0xffffffc2'),
    (0x240afc6, 'mov rdx, qword ptr [r15 + 0x38]'), (0x240afd0, 'call 0x25e9f10'),
    (0x25e9f18, 'cmp rdx, 0x100'), (0x25e9f21, 'test dl, dl'), (0x25e9f23, 'js 0x25ea000'),
    (0x2674b87, 'movzx ecx, byte ptr [rsi]'), (0x2674b91, 'movsxd rcx, dword ptr [rsi + rcx*4]'),
    (0x2674b95, 'add rcx, rsi'), (0x2674b98, 'jmp rcx')]:
    show(a, op)
chains = []
chain_table = rip(0x2674b8a)
for n in range(4):
    addr = slot(chain_table, n)
    marker = show(addr + 20).operands[1].imm
    word = bytearray(marker - 0xa0)
    for a in (addr + 44, addr + (49 if n == 0 else 52)):
        dest, src = show(a).operands
        assert src.type == capstone.CS_OP_IMM
        word[dest.mem.disp:dest.mem.disp + dest.size] = src.imm.to_bytes(dest.size, 'little')
    chains.append(bytes([marker]) + word)
print('chain encodings', chains)


def fix(s):
    if len(s) > 31:
        raise ValueError("fixstr too long: %d bytes" % len(s))
    return bytes([0xa0 + len(s)]) + s


def expected(tag):
    for n, chain in enumerate(chains):
        for named in (True, False):
            fields = [(names[2], fix(tag)), (b'signatureChainId', fix(b'0x312')),
                      (b'hyperliquidChain', chain), (b'amount', fix(b'42')),
                      (b'toPerp', bytes([0xc2 | (n & 1)])),
                      (b'nonce', bytes([127]) if not n else bytes([0xcc, 127 + n]))]
            yield (b'\x86' if named else b'\x96') + b''.join(
                (fix(key) if named else b'') + value for key, value in fields)


rust = ['rustc', '+1.95.0', '--edition=2021']
print(subprocess.check_output(rust + ['-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
    lib = Path(tmp) / 'libnode115_usd_class_transfer.rlib'
    exe = Path(tmp) / 'probe'
    subprocess.run(rust + ['--crate-type=rlib', '--crate-name=node115_usd_class_transfer',
                           ROOT / 'src/node115-usd-class-transfer/src/lib.rs', '-o', lib], check=True)
    subprocess.run(rust + [PACKET / 'probe.rs', '--extern', f'node115_usd_class_transfer={lib}',
                           '-o', exe], check=True)
    actual = list(map(bytes.fromhex, subprocess.check_output([exe], text=True).splitlines()))
assert actual == list(expected(names[3]))
assert all(x != y for x, y in zip(actual, expected(names[1])))
for row in actual:
    print(row.hex())
print('8/8 complete outputs match; substituting metadata name changes 8/8')
