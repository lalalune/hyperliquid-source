"""Offline RE-012 / #3927 projection sort cleanup. Run from repository root."""
import hashlib
import io
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM
from elftools.elf.elffile import ELFFile

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Path('artifacts/node/115/hl-node').read_bytes()
if hashlib.sha256(image).hexdigest() != DIGEST:
    raise ValueError('wrong node')
print('RE-012 #3927 node115', DIGEST)
elf = ELFFile(io.BytesIO(image))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def section(name):
    s = elf.get_section_by_name(name)
    return s['sh_addr'], s.data()


hdr, table = section('.eh_frame_hdr')
eh, frames = section('.eh_frame')
ex, tables = section('.gcc_except_table')
text, code = section('.text')
plt, stubs = section('.plt')
check(table[:4] == bytes.fromhex('011b033b'), 'header encoding')


def fde(index, start, size):
    pc, offset = struct.unpack_from('<ii', table, 12 + 8 * index)
    va = hdr + offset
    pos = va - eh
    length, back, delta, span, aug = struct.unpack_from('<IIiIB', frames, pos)
    check(hdr + pc == va + 8 + delta == start and span == size, 'FDE range')
    cie = pos + 4 - back
    if aug == 4:
        check(frames[cie+8:cie+19] == bytes.fromhex('017a504c5200017810079b')
              and frames[cie+23:cie+25] == b'\x1b\x1b', 'zPLR')
        lsda = va + 17 + struct.unpack_from('<i', frames, pos + 17)[0]
    else:
        check(aug == 0 and frames[cie+8:cie+17] ==
              bytes.fromhex('017a5200017810011b'), 'zR')
        lsda = 0
    check(length >= 13 + aug, 'short FDE')
    print(f'FDE {va:#x} [{start:#x},{start+span:#x}) LSDA {lsda:#x}')
    return lsda


def sites(data):
    # Omitted LPStart/type table, ULEB128 call-site entries, short table.
    check(data[:4] == bytes.fromhex('ffff0110'), 'LSDA encoding')
    stream = io.BytesIO(data[4:20])

    def uleb():
        n = shift = 0
        while True:
            b = stream.read(1)[0]
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7

    rows = []
    while stream.tell() < 16:
        start, length, pad, action = (uleb() for _ in range(4))
        rows.append((start, start + length, pad, action))
    check(rows == [(0, 205, 0, 0), (205, 248, 253, 0), (248, 274, 0, 0)],
          'cleanup interval')
    return rows


def decode(base, raw):
    ins = {i.address-base: i for i in md.disasm(raw, base)}
    check(sum(i.size for i in ins.values()) == len(raw), 'decode')
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type == CS_OP_IMM:
            check(i.operands[0].imm - base in ins, 'jump boundary')
    return ins


def expect(ins, offset, pattern):
    i = ins[offset]
    check(f'{i.mnemonic} {i.op_str}'.strip() == pattern, f'instruction +{offset:#x}')


def slot(i):
    check('rip + ' in i.op_str, 'RIP operand')
    return i.address + i.size + i.disp


relocs = {addr: (info, value) for addr, info, value in struct.iter_unpack(
    '<QQq', section('.rela.dyn')[1]) if addr in (0x64df4a0, 0x64e0e58)}
check(relocs == {0x64df4a0: (8, 0x635de30), 0x64e0e58: (8, 0x152d390)}, 'RELA')
resume = next(md.disasm(stubs[0x63f0a50-plt:], 0x63f0a50))
rela = elf.get_section_by_name('.rela.plt')
symbols = elf.get_section(rela['sh_link'])
check(resume.mnemonic == 'jmp' and any(
    r['r_offset'] == slot(resume) and r['r_info_type'] == 7 and
    symbols.get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
    for r in rela.iter_relocations()), 'resume import')
print('relative slots', [(hex(k), hex(v)) for k, (_, v) in relocs.items()],
      'resume slot', hex(slot(resume)))


def wrapper(base, producer, raw, data):
    ins = decode(base, raw)
    rows = sites(data)
    covered = [o for o, i in ins.items() if i.mnemonic == 'call'
               and any(a <= o and o+i.size <= b and pad for a, b, pad, _ in rows)]
    check(covered == [0xdd, 0xf2], 'protected calls')
    for off, op in {
        0x38: 'lea rdi, [rsp + 8]', 0x42: f'call {producer:#x}',
        0x47: 'mov r14, qword ptr [rsp + 0x18]', 0x4c: 'test r14, r14',
        0x4f: f'je {base+0x8c:#x}', 0x51: 'mov r15, qword ptr [rsp + 0x10]',
        0x56: 'cmp r14, 1', 0x5a: f'jne {base+0xc7:#x}',
        0x85: 'call 0x1539de0', 0xc7: 'cmp r14, 0x15', 0xcb: f'jae {base+0xe7:#x}',
        0xd7: 'mov rdi, r15', 0xda: 'mov rsi, r14', 0xdd: 'call 0x14c6d40',
        0xe2: f'jmp {base+0x5c:#x}', 0xec: 'mov rdi, r15', 0xef: 'mov rsi, r14',
        0xf8: f'jmp {base+0x5c:#x}', 0xfd: 'mov rbx, rax',
        0x100: 'lea rdi, [rsp + 8]', 0x105: 'call 0x15bf2c0',
        0x10a: 'mov rdi, rbx', 0x10d: 'call 0x63f0a50',
    }.items():
        expect(ins, off, op)
    check(slot(ins[0xf2]) == 0x64e0e58, 'long sort')
    return ins


def cleanup(raw):
    ins = decode(0x15bf2c0, raw)
    for off, op in {
        9: 'mov r14, rdi', 0xc: 'mov rbx, qword ptr [rdi + 8]',
        0x10: 'mov r15, qword ptr [rdi + 0x10]', 0x14: 'test r15, r15',
        0x17: 'je 0x15bf30e', 0x19: 'lea r12, [rbx + 8]',
        0x24: 'jmp 0x15bf2f9', 0x30: 'add r12, 0x18', 0x34: 'dec r15',
        0x37: 'je 0x15bf30e', 0x39: 'mov rsi, qword ptr [r12 - 8]',
        0x3e: 'test rsi, rsi', 0x41: 'je 0x15bf2f0', 0x43: 'mov rdi, qword ptr [r12]',
        0x47: 'xor edx, edx', 0x49: 'call r13', 0x4c: 'jmp 0x15bf2f0',
        0x4e: 'mov rax, qword ptr [r14]', 0x51: 'test rax, rax',
        0x54: 'je 0x15bf332', 0x56: 'shl rax, 3', 0x5a: 'lea rsi, [rax + rax*2]',
        0x5e: 'mov rdi, rbx', 0x61: 'xor edx, edx', 0x7b: 'ret',
    }.items():
        expect(ins, off, op)
    check(ins[0x1d].op_str.startswith('r13, ') and ins[0x6c].mnemonic == 'jmp'
          and slot(ins[0x1d]) == slot(ins[0x6c]) == 0x64df4a0, 'release slot')
    return ins


def reject(fn, data, pos, reason):
    changed = bytearray(data)
    changed[pos] ^= 8
    try:
        fn(bytes(changed))
    except ValueError as error:
        if str(error) != reason:
            raise
        print(f'rejected +{pos:#x} {data[pos]:02x}->{changed[pos]:02x}', reason)
        return
    raise AssertionError('accepted corruption')


def dump(ins, offsets):
    for off in offsets:
        i = ins[off]
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())


for index, base, producer in [(3324, 0x15b58c0, 0x153f470), (3325, 0x15b59e0, 0x1540a40)]:
    addr = fde(index, base, 274)
    data = tables[addr-ex:addr-ex+20]
    raw = code[base-text:base-text+274]
    ins = wrapper(base, producer, raw, data)
    print(data.hex(), sites(data))
    dump(ins, [0x38, 0x42, 0x85, 0xdd, 0xf2, 0xfd, 0x100, 0x105, 0x10a, 0x10d])
    reject(sites, data, 12, 'cleanup interval')
    reject(lambda b: wrapper(base, producer, b, data), raw, 0x104, 'instruction +0x100')

fde(3464, 0x15bf2c0, 124)
raw = code[0x15bf2c0-text:0x15bf33c-text]
ins = cleanup(raw)
dump(ins, ins)
reject(cleanup, raw, 0x33, 'instruction +0x30')
print('PASS 4 protected calls, 2 pads, 1 common cleanup, 5 corruptions')
