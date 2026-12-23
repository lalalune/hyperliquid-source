"""Offline #115 book insert binding. Run from the checkout root."""
import hashlib
import io
from pathlib import Path
import platform
import struct

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS = {
    0x23ebea0: (0x23f0a75, 0x11082bc),
    0x23f0a80: (0x23f5453, 0x1108310),
    0x243d260: (0x243d309, 0xd0f9e8),
    0x26d4b60: (0x26d4c4c, 0xd443c4),
    0x1c9a1d0: (0x1c9a977, 0x10a8a24),
}


def check(ok, what):
    if not ok:
        raise ValueError(what)


# Selected relative jump-table edges, restricted to index zero.
TABLES = {
    0x23ec5cc: 0x23ec5be, 0x23ed126: 0x23ed113, 0x23ed6e5: 0x23ed6d7,
    0x23f0f76: 0x23f0f68, 0x23f1fd6: 0x23f1fc8, 0x23f25e8: 0x23f25da,
}


def decode(start, data):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {pc: (n, op, args) for pc, n, op, args in decoder.disasm_lite(data, start)}
    check(sum(i[0] for i in code.values()) == len(data), 'incomplete decode')
    # Calls fall through. Only selected table edges are followed.
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc not in code:
            continue
        seen.add(pc)
        n, op, args = code[pc]
        if pc in TABLES:
            lea = TABLES[pc]
            length, mnemonic, operands = code[lea]
            check((op, args, mnemonic) == ('jmp', 'rax', 'lea'), 'dispatch')
            base = lea + length - int(operands.split()[-1][:-1], 16)
            offset, = elf.address_offsets(base, 4)
            target = base + struct.unpack_from('<i', raw, offset)[0]
            check(target in code, 'table edge')
            print(f'{pc:x} table {base:x}[0] -> {target:x}')
            todo.append(target)
        if op.startswith('j') and args.startswith('0x'):
            todo.append(int(args, 16))
        if op not in ('jmp', 'ret', 'ud2', 'int3'):
            todo.append(pc + n)
    return {pc: code[pc] for pc in sorted(seen)}


def binding(code):
    for pc, expected in {
        0x23eeb94: 'call 0x243d260', 0x23f3c25: 'call 0x243d260',
        0x243d2b6: 'je 0x243d2d0', 0x243d2c7: 'jb 0x243d2d9',
        0x243d2fd: 'call 0x26d4b60', 0x26d4b74: 'je 0x26d4bb9',
        0x26d4ba0: 'call 0x1c9a1d0', 0x26d4bb7: 'jmp 0x26d4c00',
        0x26d4bf9: 'mov qword ptr [rax + rcx*8 + 8], rdx',
        0x26d4c00: 'inc qword ptr [r15 + 0x10]',
        0x1c9a1ec: 'jae 0x1c9a240', 0x1c9a1f9: 'ja 0x1c9a22c',
        0x1c9a22e: 'mov qword ptr [rbp + rax*8 + 8], r12',
        0x1c9a233: 'mov word ptr [rbp + 0x62], bx',
        0x1c9a23b: 'jmp 0x1c9a81a',
    }.items():
        check(pc in code and ' '.join(code[pc][1:]) == expected, hex(pc))


raw = Path('artifacts/node/115/hl-node').read_bytes()
check(hashlib.sha256(raw).hexdigest() == DIGEST, 'target')
print('RE-006 #3915 node115', DIGEST)
print('python', platform.python_version(), 'capstone', capstone.__version__,
      'pyelftools', elftools.__version__)
elf = ELFFile(io.BytesIO(raw))
dwarf = elf.get_dwarf_info()
frame = dwarf.eh_frame_sec
cfi = CallFrameInfo(frame.stream, frame.size, frame.address, dwarf.structs, for_eh_frame=True)
code, bodies = {}, {}
for start, (end, va) in BOUNDS.items():
    fde = cfi._parse_entry_at(va - frame.address)
    check((fde['initial_location'], fde['address_range']) == (start, end-start), 'FDE')
    offset, = elf.address_offsets(start, end-start)
    bodies[start] = raw[offset:offset + end-start]
    code.update(decode(start, bodies[start]))
    print(f'FDE {va:x} {start:x}..{end:x} {end-start} bytes')

binding(code)
# Freeze all reachable operands in the selected caller blocks and normal paths.
for lo, hi in [(0x23eeb7a, 0x23eeba0), (0x23f3c0b, 0x23f3c31),
               (0x243d260, 0x243d309), (0x26d4b60, 0x26d4c23),
               (0x1c9a1d0, 0x1c9a240), (0x1c9a81a, 0x1c9a837)]:
    for pc, (_, op, args) in code.items():
        if lo <= pc < hi:
            print(f'{pc:x} {op} {args}'.rstrip())

pc = 0x1c9a21d
size, op, arg = code[pc]
check(op == 'call' and arg.startswith('qword ptr [rip + '), 'shift call')
slot = pc + size + int(arg.split()[-1][:-1], 16)
rel = elf.get_section_by_name('.rela.dyn')
entry, = (r for r in rel.iter_relocations() if r['r_offset'] == slot)
name = elf.get_section(rel['sh_link']).get_symbol(entry['r_info_sym']).name
check(entry['r_info_type'] == 6 and name == 'memmove', 'shift import')
print(hex(slot), 'GLOB_DAT', name)

# Re-decode corrupt copies below the artifact digest check.
for start, pc, index, old, new in [
    (0x243d260, 0x243d2fd, 1, 0x5e, 0x5f),
    (0x26d4b60, 0x26d4c00, 3, 0x10, 0x18),
    (0x1c9a1d0, 0x1c9a22e, 4, 8, 0x10),
]:
    data = bytearray(bodies[start])
    check(data[pc-start+index] == old, 'control preimage')
    data[pc-start+index] = new
    altered = {k: v for k, v in code.items() if not start <= k < BOUNDS[start][0]}
    altered.update(decode(start, data))
    try:
        binding(altered)
    except ValueError as err:
        check(str(err) == hex(pc), 'unexpected rejection')
        print(f'REJECT {pc:x}+{index} {old:02x}->{new:02x}', *altered[pc][1:])
    else:
        raise ValueError('corruption accepted')
