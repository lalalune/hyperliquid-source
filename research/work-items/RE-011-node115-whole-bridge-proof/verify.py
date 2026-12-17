"""Offline ELF comparison for the deposit report predicate and its search callees."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY = 0x3f0e280
CALLER = 0x44d6400
# Expected symbol family, not an address assigned to compiler output.
FAMILY = {ENTRY: 'has_report', 0x35beca0: 'search_tree', 0x35be980: 'search_tree',
          0x45544d0: 'vec_deque', 0x45541a0: 'vec_deque', 0x4544f20: 'core5slice'}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(elf, section, va, size):
    sec = elf.get_section_by_name(section)
    offset = va - sec['sh_addr']
    require(0 <= offset <= sec['sh_size'] - size, 'section bounds')
    elf.stream.seek(sec['sh_offset'] + offset)
    return elf.stream.read(size)


def extent(elf, va):
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    base = hdr['sh_addr']
    data = hdr.data()
    require(data[:4] == bytes.fromhex('011b033b'), 'header encoding')
    lo, hi = 0, struct.unpack_from('<I', data, 8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        start, ptr = struct.unpack_from('<ii', data, 12 + 8 * mid)
        if base + start == va:
            break
        if base + start < va:
            lo = mid + 1
        else:
            hi = mid
    else:
        raise ValueError('missing FDE')
    fde = base + ptr
    length, back, delta, size = struct.unpack('<IIiI', read(elf, '.eh_frame', fde, 16))
    cie = read(elf, '.eh_frame', fde + 4 - back, 17)
    require(cie[4:17] == bytes.fromhex('00000000017a5200017810011b'), 'CIE')
    require(length >= 12 and fde + 8 + delta == va, 'FDE start')
    return fde, size


def memcmp_slot(elf):
    rel = elf.get_section_by_name('.rela.dyn')
    syms = elf.get_section(rel['sh_link'])
    # ELF64 Rela, R_X86_64_GLOB_DAT, zero addend.
    slots = [addr for addr, info, add in struct.iter_unpack('<QQq', rel.data())
             if info & 0xffffffff == 6 and not add and syms.get_symbol(info >> 32).name == 'memcmp']
    slot, = slots
    return slot


def decode(raw, va):
    ins = {i.address: i for i in MD.disasm(raw, va)}
    require(sum(i.size for i in ins.values()) == len(raw), 'partial decode')
    seen, todo = set(), [va]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        require(pc in ins, 'invalid successor')
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == X86_OP_IMM, 'indirect jump')
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2'):
            todo.append(pc + i.size)
    require(all(ins[a].mnemonic == 'nop' for a in ins.keys() - seen), 'unreachable instructions')
    return ins


def consumer(raw):
    ins = decode(raw, CALLER)
    expected = [(0x44d6597, 'lea', 'rax, [rsp + 0x70]'),
                (0x44d659c, 'lea', 'rdx, [rsp + 0xb0]'),
                (0x44d65a7, 'mov', 'rdi, rsi'), (0x44d65aa, 'mov', 'rsi, rax'),
                (0x44d65ad, 'call', hex(ENTRY)), (0x44d65b2, 'test', 'al, al'),
                (0x44d65b4, 'je', '0x44d666d'), (0x44d6670, 'mov', 'word ptr [r13], 0x2e'),
                (0x44d65d7, 'call', '0x3f0e670')]
    for pc, op, args in expected:
        require((ins[pc].mnemonic, ins[pc].op_str) == (op, args), 'consumer')
    return len(ins)


def compare(raw, va, compiled, address, bindings):
    ins = decode(raw, va)
    other = decode(compiled, address)
    require(len(raw) == len(compiled) and len(ins) == len(other), 'extent')
    refs = []
    if va == 0x35be980:
        load, use = ins[va + 0x22], ins[va + 0x78]
        require(load.mnemonic == 'mov' and load.op_str.startswith('r15, qword ptr [rip')
                and use.mnemonic == 'call' and use.op_str == 'r15', 'indirect memcmp')
        require(not any(cs.x86.X86_REG_R15 in i.regs_access()[1]
                        for pc, i in ins.items() if load.address < pc < use.address), 'clobber')
    for pc, i in ins.items():
        off = pc - va
        j = other.get(address + off)
        require(j and j.size == i.size and j.id == i.id, f'instruction +{off:x}')
        if i.mnemonic == 'call' and 'rip' not in i.op_str and i.operands[0].type != X86_OP_IMM:
            require(va == 0x35be980 and off == 0x78, 'unknown register call')
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            pos, size = i.imm_offset, i.imm_size
            dest, actual = i.operands[0].imm, j.operands[0].imm
        elif 'rip' in i.op_str:
            pos, size = i.disp_offset, i.disp_size
            dest, actual = pc + i.size + i.disp, j.address + j.size + j.disp
        else:
            require(i.bytes == j.bytes, f'body +{off:x}')
            continue
        require(size == 4 and pos + size == i.size and i.bytes[:pos] == j.bytes[:pos], 'operand')
        require(dest in bindings and bindings[dest] == actual, 'binding')
        refs.append(f'+{off+pos:x}->{dest:x}')
    equal = sum(x == y for x, y in zip(raw, compiled))
    return len(ins), equal, len(raw) - 4 * len(refs), refs


def reject(fn, args, offset, reason):
    bad = bytearray(args[0])
    bad[offset] ^= 1
    try:
        fn(bytes(bad), *args[1:])
    except ValueError as exc:
        require(str(exc) == reason, str(exc))
        print(f'rejected xor01 +{offset:x} {reason}')
        return
    raise ValueError('accepted corruption')


def verify(target, build):
    ext = {va: extent(target, va) for va in [CALLER, *FAMILY]}
    syms = list(build.get_section_by_name('.symtab').iter_symbols())
    bindings = {}
    for va, name in FAMILY.items():
        addr, = {s['st_value'] for s in syms if s['st_size'] == ext[va][1] and name in s.name}
        bindings[va] = addr
    slot = memcmp_slot(target)
    bindings[slot] = memcmp_slot(build)
    print(f'memcmp GLOB_DAT {slot:x} build={bindings[slot]:x}')
    caller = read(target, '.text', CALLER, ext[CALLER][1])
    print(f'caller {CALLER:x} fde={ext[CALLER][0]:x} size={len(caller)} ins={consumer(caller)}')
    reject(consumer, [caller], 0x1b5, 'consumer')
    for va, family in FAMILY.items():
        fde, size = ext[va]
        addr = bindings[va]
        raw = read(target, '.text', va, size)
        compiled = read(build, '.text', addr, size)
        args = [raw, va, compiled, addr, bindings]
        count, equal, fixed, refs = compare(*args)
        print(f'{va:x} fde={fde:x} build={addr:x} {family} ins={count} raw={equal}/{size} fixed={fixed} refs', *refs)
        if va == 0x35be980:
            reject(compare, args, 0x25, 'binding')
        if va == ENTRY:
            reject(compare, args, 0x33, 'binding')
            reject(compare, args, 0x59, 'body +53')


if __name__ == '__main__':
    with TARGET.open('rb') as stream, tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == SHA, 'target')
        print(SHA, platform.python_version(), cs.__version__, elftools.__version__)
        print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
        output = Path(tmp) / 'lookup.so'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=cdylib',
                        '-C', 'lto=thin', '-C', 'codegen-units=16', '-O',
                        '-C', 'llvm-args=-inline-threshold=100', '-C', 'overflow-checks=yes',
                        'lookup.rs', '-o', output], cwd=HERE, check=True)
        with output.open('rb') as obj:
            verify(ELFFile(stream), ELFFile(obj))
