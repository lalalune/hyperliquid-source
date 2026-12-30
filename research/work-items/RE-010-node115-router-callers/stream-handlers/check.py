"""ELF VA evidence and independent civil calendar expectations."""
import calendar
import datetime
import hashlib
import struct
import sys
from pathlib import Path

import capstone
sys.path.insert(0, 'tools')
from risk_position_update115 import load_image

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = load_image(expected=SHA)
print(SHA, capstone.__version__, sys.version.split()[0])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ops = {}
for start in (0x27048a0, 0x2bda7c0, 0x2c06530, 0x2c2cb40, 0x2c143d0):
    _, end = elf.exact_fde(start)
    offset = elf.offset(start)
    body = elf.blob[offset:offset+end-start]
    print(hex(start), len(body), hashlib.sha256(body).hexdigest())
    ops.update((i.address, i) for i in md.disasm(body, start))


def expect(at, text):
    i = ops[at]
    print(hex(at), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.mnemonic+' '+i.op_str == text


for at in (0x2704c0c, 0x2704c54):
    expect(at, 'call 0x2bda7c0')
expect(0x2704b24, 'jae 0x2704bd0')
for at, reg, disp in [(0x2704a7e,'eax',96),(0x2704ab2,'edx',100),(0x2704afa,'ecx',104)]:
    expect(at, f'mov {reg}, dword ptr [r15 + {disp:#x}]')
for index, target in [(18, 0x2bdae46), (23, 0x2bdafb4)]:
    table = 0x609f00
    slot = table + index*4
    delta, = struct.unpack_from('<i', elf.blob, elf.offset(slot))
    print(hex(slot), hex(delta+table))
    assert delta + table == target
    assert (delta ^ 1) + table != target
expect(0x2bdae46, 'mov rcx, qword ptr [r15 + 8]')
expect(0x2bdae4a, 'mov r8, qword ptr [r15 + 0x10]')
expect(0x2bdae57, 'call 0x2c06530')
expect(0x2c067f9, 'call 0x2c2cb40')
expect(0x2c2cc52, 'mov eax, dword ptr [r15 + 0x68]')
expect(0x2c2cc5a, 'mov rax, qword ptr [r15 + 0x60]')
expect(0x2c2cc6d, 'mov edx, 5')
expect(0x2bdafb4, 'add r15, 8')
expect(0x2bdafc4, 'call 0x2c143d0')
expect(0x2c148e6, 'mov eax, dword ptr [rcx + 0x68]')
expect(0x2c148f0, 'mov rax, qword ptr [rcx + 0x60]')
expect(0x2c14901, 'movups xmm0, xmmword ptr [rax]')
expect(0x2c1490c, 'mov rax, qword ptr [rax + 0xd]')
expect(0x2c14944, 'call 0x2dbf9f0')
expect(0x2c14949, 'mov al, 0xe')

rows = []
for year in (1, 4, 100, 400, 1600, 1900, 1969, 1970, 2000, 2024, 2100, 2400, 9999):
    first = datetime.date(year, 1, 1)
    flags = (first.weekday()+5) % 7 + 1
    if not calendar.isleap(year):
        flags |= 8
    for ordinal in (1, 59, 60, 61, 365 + calendar.isleap(year)):
        day = first + datetime.timedelta(days=ordinal-1)
        packed = (year << 13) | (ordinal << 4) | flags
        rows.append(f'{packed} {day.toordinal()}\n')
Path(__file__).with_name('calendar.txt').write_text(''.join(rows), encoding="utf-8")
print(len(rows), 'calendar cases')

for start in (0x2704bfb, 0x2704c43):
    expect(start, 'mov rsi, r15')
    expect(start+3, 'lea rdx, [rsp + 0xa0]')
    expect(start+14, 'mov rcx, rbp')
expect(0x2bda7d1, 'mov r15, rcx')
expect(0x2bda7d4, 'mov r12, rdx')
expect(0x2bda7d7, 'mov r13, rsi')
for start in (0x2bdae51, 0x2bdafbb):
    expect(start, 'mov rsi, r13')
    expect(start+3, 'mov rdx, r12')
expect(0x2c06547, 'mov r13, rdx')
expect(0x2c066bc, 'mov eax, dword ptr [r13 + 0x10]')
expect(0x2c066c0, 'mov dword ptr [rsp + 0x10], eax')
expect(0x2c066c4, 'movups xmm0, xmmword ptr [r13]')
expect(0x2c066c9, 'movaps xmmword ptr [rsp], xmm0')
expect(0x2c067ed, 'mov rdx, rsp')
expect(0x2c067f0, 'mov rsi, r12')
expect(0x2c067f3, 'mov rcx, r15')
expect(0x2c067f6, 'mov r8, r14')
expect(0x2c143e4, 'mov r14, rdx')
expect(0x2c14918, 'mov eax, dword ptr [r14 + 0x10]')
expect(0x2c14923, 'movups xmm0, xmmword ptr [r14]')
