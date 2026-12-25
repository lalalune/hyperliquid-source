"""Find names in a function that scan.py does not keep: names compared or stored one byte at a time. Nothing here reads the registry. New code, MIT."""
import re, struct

LETTER = re.compile(rb'[A-Za-z]')


def decode(b, a):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return list(md.disasm(b.image.read('.text', a, b.size[a]), a))


def read(b, a):
    """Strings that the body compares with its input byte by byte: `cmp byte [reg+0], c0`, `cmp byte [reg+1], c1`, ... in code order.
    A name whose first letter was read by a switch starts with `?`."""
    from capstone import x86 as X
    out, text = set(), ''
    for i in decode(b, a):
        if i.id != X.X86_INS_CMP or len(i.operands) != 2:
            continue
        m, c = i.operands
        if m.type == X.X86_OP_MEM and m.size == 2 and c.type == X.X86_OP_IMM and not m.mem.disp and not m.mem.index and (t := struct.pack('<H', c.imm & 0xffff)).isalnum():
            out.add(t.decode())  # a name of two letters compared at once
        if m.type != X.X86_OP_MEM or m.size != 1 or c.type != X.X86_OP_IMM or m.mem.index or m.mem.base in (X.X86_REG_RIP, X.X86_REG_RSP) or not 32 <= c.imm < 127:
            continue
        if m.mem.disp == 0 or m.mem.disp == 1 != len(text):
            text = '?' * m.mem.disp
        if m.mem.disp == len(text):
            text += chr(c.imm)
            out.add(text)
        else:
            text = ''
    return out


def written(b, a):
    """Strings of the body that can be keys: one letter stored as a byte (MessagePack 0xa1 before it), and .rodata text passed by address with a
    length loaded within four instructions."""
    from capstone import x86 as X
    code, out, short = decode(b, a), set(), False

    def size(i):
        if i.id == X.X86_INS_MOV and i.operands[0].type != X.X86_OP_REG or i.id not in (X.X86_INS_MOV, X.X86_INS_PUSH):
            return 0
        return i.operands[-1].imm if i.operands[-1].type == X.X86_OP_IMM else 0
    for k, i in enumerate(code):
        if i.id == X.X86_INS_MOV and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM:
            c = i.operands[1].imm & 255
            if c == 0xa1:
                short = True
            elif short and LETTER.fullmatch(bytes([c])):
                out.add(chr(c))
        if i.id == X.X86_INS_LEA and i.operands[1].mem.base == X.X86_REG_RIP:
            to = i.address + i.size + i.operands[1].mem.disp
            for j in code[max(0, k - 4):k + 5]:
                if j.operands and 0 < size(j) <= 40 and (t := b.image.text(to, size(j))):
                    out.add(t)
    return out


def holds(b, a, how, keys):
    found = read(b, a) if how == 'read' else written(b, a)
    return all(k in found or how == 'read' and '?' + k[1:] in found for k in keys)
