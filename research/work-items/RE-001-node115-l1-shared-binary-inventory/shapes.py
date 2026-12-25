"""What a body shows about its arguments: the L1Maps it walks, the offsets it reads, the addresses it hands on, and single instructions.

A method shows the type of its receiver this way (rule R4). An L1Map is a sorted ring (capacity, pointer, head, length) or, if the first word is
0x8000000000000000, a B-tree. A walk loads the first word, tests it for that value and multiplies ring indexes by the row size.
Registers are followed in code order, through copies and stack slots; nothing here reads the registry. New code, MIT.
"""
import collections
import capstone
from capstone import x86 as X

ARGS = {'rdi': 0, 'rsi': 1, 'rdx': 2, 'rcx': 3, 'r8': 4, 'r9': 5}
VOLATILE = ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11']
NICHE = 1 << 63
_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_MD.detail = True


def code(image, a, size):
    return list(_MD.disasm(image.read('.text', a, size), a))


def text(image, a, size):
    """The instructions as lines `mnemonic operands`, blanks replaced by `_`."""
    return '\n'.join(('%s %s' % (i.mnemonic, i.op_str)).strip().replace(' ', '_') for i in code(image, a, size))


def uses(image, a, size):
    """-> {(argument, base offset): offsets read or written}, {call target or 0: {(position, argument, offset)}}"""
    held = {k: (v, 0) for k, v in ARGS.items()}
    slots, offsets, passed = {}, collections.defaultdict(set), collections.defaultdict(set)
    for i in code(image, a, size):
        o, name = i.operands, i.reg_name
        for x in o:
            if x.type == X.X86_OP_MEM and x.mem.base and name(x.mem.base) in held and i.id != X.X86_INS_LEA and not x.mem.index:
                n, at = held[name(x.mem.base)]
                offsets[n].add(at + x.mem.disp)
        if i.group(X.X86_GRP_CALL):
            to = 0
            if o[0].type == X.X86_OP_IMM:
                to = o[0].imm
            elif o[0].type == X.X86_OP_MEM and o[0].mem.base == X.X86_REG_RIP:
                to = image.relative.get(i.address + i.size + o[0].mem.disp, 0)
            passed[to] |= {(k, *held[r]) for r, k in ARGS.items() if r in held}
            for r in VOLATILE:
                held.pop(r, None)
            continue
        stack = next((x.mem.disp for x in o if x.type == X.X86_OP_MEM and x.mem.base == X.X86_REG_RSP and not x.mem.index), None)
        if len(o) == 2 and i.id == X.X86_INS_MOV and o[0].type == X.X86_OP_REG and o[0].size == 8:
            s = held.get(name(o[1].reg)) if o[1].type == X.X86_OP_REG else slots.get(stack)
            held.pop(name(o[0].reg), None)
            if s:
                held[name(o[0].reg)] = s
        elif len(o) == 2 and i.id == X.X86_INS_MOV and stack is not None:
            slots.pop(stack, None)
            if o[1].type == X.X86_OP_REG and name(o[1].reg) in held:
                slots[stack] = held[name(o[1].reg)]
        elif len(o) == 2 and i.id == X.X86_INS_LEA and o[1].mem.base and name(o[1].mem.base) in held and not o[1].mem.index:
            n, at = held[name(o[1].mem.base)]
            held[name(o[0].reg)] = n, at + o[1].mem.disp
        elif len(o) == 2 and i.id == X.X86_INS_ADD and o[1].type == X.X86_OP_IMM and o[0].type == X.X86_OP_REG and name(o[0].reg) in held:
            n, at = held[name(o[0].reg)]
            held[name(o[0].reg)] = n, at + o[1].imm
        else:
            for r in i.regs_access()[1]:
                held.pop(name(r), None)
    return offsets, passed


def rings(image, a, size):
    """[(argument, offset, row sizes)] for each L1Map that the body walks through a pointer argument, in code order."""
    held = {k: (v, 0) for k, v in ARGS.items()}
    slots, niche, word, factor, out = {}, set(), {}, {}, []
    maps = held, word, factor

    def drop(r):
        for m in maps:
            m.pop(r, None)
        niche.discard(r)

    def found(at):
        out.append([*at, set()])
    for i in code(image, a, size):
        o, m, name = i.operands, i.mnemonic, i.reg_name
        if i.group(X.X86_GRP_CALL):
            for r in VOLATILE:
                drop(r)
            continue
        if not o:
            continue
        r0 = name(o[0].reg) if o[0].type == X.X86_OP_REG else None
        mem = next((x.mem for x in o if x.type == X.X86_OP_MEM), None)
        base = name(mem.base) if mem and mem.base else None
        if out and mem and mem.index and (mem.scale > 1 or m == 'lea'):
            index = name(mem.index)
            if m == 'lea' and base == index:
                drop(r0)
                factor[r0] = mem.scale + 1
                continue
            if mem.scale > 1:
                out[-1][2].add(factor.get(index, 1) * mem.scale)
        if m == 'cmp' and len(o) == 2:
            regs = [name(x.reg) for x in o if x.type == X.X86_OP_REG]
            if niche.intersection(regs):
                if base in held:
                    found((held[base][0], held[base][1] + mem.disp))
                for r in regs:
                    if r in word:
                        found(word[r])
            continue
        if m == 'neg' and r0 in word:
            found(word[r0])
        if m == 'imul' and len(o) == 3 and out:
            out[-1][2].add(o[2].imm)
            drop(r0)
            continue
        if m == 'shl' and r0 and len(o) == 2 and out:
            out[-1][2].add(factor.get(r0, 1) << o[1].imm)
            continue
        if m in ('mov', 'movabs') and r0 and len(o) == 2 and o[0].size == 8:
            src, p, w, f, c = o[1], None, None, None, False
            if src.type == X.X86_OP_REG:
                s = name(src.reg)
                p, w, f, c = held.get(s), word.get(s), factor.get(s), s in niche
            elif src.type == X.X86_OP_IMM:
                c = src.imm & (1 << 64) - 1 == NICHE
            elif base in held and not mem.index:
                w = held[base][0], held[base][1] + mem.disp
            elif base == 'rsp' and not mem.index:
                p = slots.get(mem.disp)
            drop(r0)
            for d, v in zip(maps, (p, w, f)):
                if v is not None:
                    d[r0] = v
            if c:
                niche.add(r0)
            continue
        if m == 'mov' and base == 'rsp' and not mem.index:
            slots.pop(mem.disp, None)
            if o[1].type == X.X86_OP_REG and name(o[1].reg) in held:
                slots[mem.disp] = held[name(o[1].reg)]
            continue
        if m == 'lea' and base in held and not mem.index:
            at = held[base][0], held[base][1] + mem.disp
            drop(r0)
            held[r0] = at
            continue
        for r in i.regs_access()[1]:
            drop(name(r))
    return [(n, at, tuple(sorted(s))) for n, at, s in out]
