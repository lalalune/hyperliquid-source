"""Small #115-specific ELF and instruction readers. No mapped image is executed."""
import hashlib
import struct
from collections import defaultdict
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
from elf_records import Image, check, i32

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE, STATE, VTABLE, LOC = 0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278
SLOT, ONCE, MUT, SHIM, INIT = 0x64df9f0, 0x5c87d50, 0x155fd80, 0x1568980, 0x1568de0
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extent(img, start):
    fde = img.frames[start]
    row = img.frame(fde)
    check(fde + 8 + i32(row, 8) == start, 'FDE origin')
    size = i32(row, 12)
    check(0 < size < 1000000, 'FDE size')
    return size


def code(img, start, size=None):
    if size is None:
        size = extent(img, start)
    ins = list(decoder.disasm(img.read(start, size), start))
    check(ins and after(ins[-1]) == start + size, f'{start:#x} truncated instruction')
    return {i.address: i for i in ins}


def rip(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return after(i) + op.mem.disp
    return None


def stack(op):
    check(op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.index == 0, 'stack operand')
    return op.mem.disp


def reg(i, k=0):
    op = i.operands[k]
    check(op.type == X86_OP_REG, f'{i.address:#x} register')
    return i.reg_name(op.reg)


def after(i):
    return i.address + i.size


def target(i):
    check(i.operands[0].type == X86_OP_IMM, f'{i.address:#x} direct branch')
    return i.operands[0].imm


def text(i):
    return (i.mnemonic + ' ' + i.op_str).rstrip()


def predecessors(fn):
    """Intraprocedural, direct, normal edges only. Calls may return to the next PC."""
    pred = defaultdict(set)
    for p, i in fn.items():
        if i.group(capstone.CS_GRP_JUMP):
            if i.operands[0].type == X86_OP_IMM and target(i) in fn:
                pred[target(i)].add(p)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3') and after(i) in fn:
            pred[after(i)].add(p)
    return pred


def relative(img, addr):
    k, add, name = img.dynamic[addr]
    check((k, name) == (8, ''), f'{addr:#x} expected R_X86_64_RELATIVE')
    return add


def lsda(img, fn):
    """Read the call-site table used here. Action chains are outside this check."""
    row = img.frame(img.frames[fn])
    if row[16] == 0:
        return None, []
    addr = img.unwind(fn)[2]
    p = addr

    def byte():
        nonlocal p
        p += 1
        return img.read(p - 1, 1)[0]

    def uleb():
        n = 0
        for scale in range(0, 64, 7):
            x = byte()
            n |= (x & 127) << scale
            if x < 128:
                return n
        raise ValueError('oversize ULEB128')

    check(byte() == 255, 'LPStart must be omitted')
    kind = byte()
    check(kind in (0xff, 0x9b), 'unexpected type encoding')
    if kind != 0xff:
        uleb()
    check(byte() == 1, 'call-site encoding')
    length = uleb()
    end = p + length
    out = []
    while p < end:
        start, size, landing, action = uleb(), uleb(), uleb(), uleb()
        check(start + size <= extent(img, fn), 'call-site bounds')
        out.append((fn + start, fn + start + size, fn + landing if landing else 0, action))
    check(p == end, 'LSDA boundary')
    return addr, out


def landing(img, fn, call):
    addr, rows = lsda(img, fn)
    matches = [r for r in rows if r[0] <= call.address and after(call) <= r[1]]
    if not addr:
        return 'no-LSDA'
    if not matches:
        return 'uncovered'
    check(len(matches) == 1, 'non-unique landing')
    _, _, lp, action = matches[0]
    return (hex(lp) if lp else '-') + '/' + str(action)
