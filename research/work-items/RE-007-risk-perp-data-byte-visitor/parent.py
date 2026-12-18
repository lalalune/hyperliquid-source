"""Cross-check the independent array and map paths of the PerpData parent."""
import io
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

v = runpy.run_path(str(Path(__file__).with_name('verify.py')))
tier, require, decode = v['tier'], v['require'], v['decode']
data = v['seq']['NODE'].read_bytes()
require(v['sha'](data) == tier['SHA'], 'digest')
elf = ELFFile(io.BytesIO(data))
start, end = 0x18e0910, 0x18e1e9a
frames = {r['start']: r['end'] for r in tier['eh_frame_records'](data)[1]}
require(frames[start] == end, 'parent FDE')


def read(addr, n):
    offset, = elf.address_offsets(addr, n)
    return data[offset:offset+n]


def check(body, verbose=False):
    ins = {i.address: i for i in decode(body, start)}

    def op(addr, name, operand):
        i = ins[addr]
        require((i.mnemonic, i.op_str) == (name, operand), 'parent opcode')
        if verbose:
            print(hex(addr), i.bytes.hex(), name, operand)

    def ref(addr, target):
        i = ins[addr]
        require(i.mnemonic == 'lea' and addr+i.size+i.disp == target, 'reference')
        if verbose:
            print(hex(addr), i.bytes.hex(), '->', hex(target))

    for n, site in enumerate([0x18e0a88, 0x18e0ab4, 0x18e0aed, 0x18e0b26, 0x18e0b57]):
        if n:
            op(site-3, 'cmp', f'ebp, {n}')
        else:
            op(site-2, 'test', 'ebp, ebp')
        op(site, 'je', '0x18e1906' if n < 4 else '0x18e1d11')
    for site, index in [(0x18e190b, 3), (0x18e1d16, 4)]:
        ref(site, 0x641f1d0)
        ref(site+7, 0x641ce90)
        op(site+14, 'mov', f'esi, {index}')
    op(0x18e1d29, 'jmp', '0x18e191e')
    op(0x18e191e, 'call', '0x17fbb40')
    for array, mapping, dest, label, text in [
        (0x18e0aa0, 0x18e0da7, 0x17c3700, 0x5ea8db, b'SideMap'),
        (0x18e0ad9, 0x18e0ec2, 0x17f48b0, 0x5ea8db, b'SideMap'),
        (0x18e0b12, 0x18e0e35, 0x17d63f0, 0x5f420d, b'Szi'),
    ]:
        require(dest in frames and read(label, len(text)) == text, 'type')
        ref(array-(18 if array == 0x18e0aa0 else 15), label)
        ref(mapping-7, label)
        op(array, 'call', hex(dest))
        op(mapping, 'call', hex(dest))
    op(0x18e0a2b, 'test', 'r15d, r15d')
    op(0x18e0a2e, 'je', '0x18e1592')
    op(0x18e1592, 'xorps', 'xmm0, xmm0')
    op(0x18e1595, 'movaps', 'xmmword ptr [rsp + 0x110], xmm0')
    op(0x18e159d, 'xor', 'r12d, r12d')
    op(0x18e15a0, 'xor', 'r13d, r13d')
    op(0x18e15a3, 'xor', 'r14d, r14d')
    op(0x18e15a6, 'xorps', 'xmm0, xmm0')
    op(0x18e15a9, 'movaps', 'xmmword ptr [rsp + 0x160], xmm0')
    op(0x18e15b4, 'je', '0x18e19f0')
    op(0x18e15bd, 'je', '0x18e1a54')
    op(0x18e18d7, 'xor', 'r14d, r14d')
    op(0x18e18e2, 'cmovne', 'r14, qword ptr [rsp + 0x120]')
    op(0x18e18f3, 'je', '0x18e19be')
    op(0x18e19be, 'xorps', 'xmm0, xmm0')
    op(0x18e19c1, 'movaps', 'xmmword ptr [rsp + 0x110], xmm0')
    op(0x18e19d1, 'je', '0x18e15a6')
    for addr, label, literal, template, call in [
        (0x18e19f3, 0x5c9041, b'p', 0x18e1a26, 0x18e1a35),
        (0x18e1a57, 0x5c8994, b'l', 0x18e1a8a, 0x18e1a99),
    ]:
        ref(addr, label)
        require(read(label, 1) == literal, 'field name')
        op(addr+15, 'mov', 'qword ptr [rsp + 0x98], 1')
        ref(template, 0x4325c4)
        op(call, 'call', '0x18be120')
    require(read(0x4325c4, 20) == b'\x0fmissing field `\xc0\x01`\x00', 'template')


body = read(start, end-start)
print('RE-007 #3916', tier['SHA'], hex(start), hex(end), v['sha'](body))
check(body, True)
for site in (0x18e0ab3, 0x18e0b56, 0x18e191a, 0x18e1d25, 0x18e15b6):
    tier['reject']('parent opcode', check, tier['flip'](body, site-start))
print('Rejected changed array lengths, missing indices and map branch')
