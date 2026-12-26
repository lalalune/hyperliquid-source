"""Find names in a function that scan.py does not keep: names compared or stored one byte at a time. Nothing here reads the registry. New code, MIT."""
import re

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
    code, out, pending = decode(b, a), set(), 0

    def size(i):
        if i.id == X.X86_INS_MOV and i.operands[0].type != X.X86_OP_REG or i.id not in (X.X86_INS_MOV, X.X86_INS_PUSH):
            return 0
        return i.operands[-1].imm if i.operands[-1].type == X.X86_OP_IMM else 0
    for k, i in enumerate(code):
        if i.id == X.X86_INS_MOV and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM:
            c = i.operands[1].imm & 255
            if c == 0xa1:
                pending += 1
            elif pending:
                if LETTER.fullmatch(bytes([c])):
                    out.add(chr(c))
                pending -= 1
        if i.id == X.X86_INS_LEA and i.operands[1].mem.base == X.X86_REG_RIP:
            to = i.address + i.size + i.operands[1].mem.disp
            for j in code[max(0, k - 4):k + 5]:
                if j.operands and 0 < size(j) <= 40 and (t := b.image.text(to, size(j))):
                    out.add(t)
    return out


def pieces(b, a):
    """Printable texts of two or more bytes that the body holds as an immediate, and every 16-byte .rodata constant it loads or compares. A single letter
    compared at offset n is kept as (n, letter), one compared by xor as (-1, letter): the last letter of a name."""
    from capstone import x86 as X
    out = set()
    for i in decode(b, a):
        if i.id == X.X86_INS_CMP and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM and 32 < i.operands[1].imm < 127:
            out.add((i.operands[0].mem.disp, chr(i.operands[1].imm)))
        if i.id == X.X86_INS_XOR and i.operands[1].type == X.X86_OP_IMM and 32 < i.operands[1].imm < 127:
            out.add((-1, chr(i.operands[1].imm)))
        for o in i.operands:
            if o.type == X.X86_OP_IMM and o.imm > 0xff:
                t = (o.imm & (1 << 64) - 1).to_bytes(8, 'little').rstrip(b'\0')
                if len(t) in (2, 3, 4, 8) and all(48 <= c < 123 for c in t):
                    out.add(t.decode())
            if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP and o.size == 16:
                to = i.address + i.size + o.mem.disp
                if b.image.inside('.rodata', to, 16):
                    t = b.image.read('.rodata', to, 16).rstrip(b'\0')
                    if len(t) > 1 and all(48 <= c < 123 for c in t):
                        out.add(t.decode())
    return out


def covered(key, parts):
    """The parts, laid over the key where they occur in it, leave no letter free."""
    free = set(range(len(key)))
    for p in parts:
        if isinstance(p, tuple):
            at = len(key) - 1 if p[0] == -1 else p[0]
            if 0 <= at < len(key) and key[at] == p[1]:
                free.discard(at)
            continue
        at = key.find(p)
        while at >= 0:
            free -= set(range(at, at + len(p)))
            at = key.find(p, at + 1)
    return not free


def packed(b, a, key):
    """The body stores the key as a MessagePack string in pieces: the header 0xa0 + length as one byte, then the text as immediates within 16 instructions."""
    from capstone import x86 as X
    code = decode(b, a)
    for k, i in enumerate(code):
        if i.id == X.X86_INS_MOV and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM and i.operands[1].imm & 255 == 0xa0 + len(key) < 0xc0:
            parts = set()
            for j in code[k + 1:k + 17]:
                for o in j.operands:
                    if o.type == X.X86_OP_IMM and j.id in (X.X86_INS_MOV, X.X86_INS_MOVABS):
                        t = (o.imm & (1 << 64) - 1).to_bytes(8, 'little').rstrip(b'\0')
                        if t and all(48 <= c < 123 for c in t):
                            parts.add(t.decode())
                    if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP and o.size == 16 and b.image.inside('.rodata', j.address + j.size + o.mem.disp, 16):
                        t = b.image.read('.rodata', j.address + j.size + o.mem.disp, 16).rstrip(b'\0')
                        if t and all(48 <= c < 123 for c in t):
                            parts.add(t.decode())
            if covered(key, {p for p in parts if p in key}):
                return True
    return False


def letters(b, a):
    """Sets of letters that one byte of input is compared with: movzx reg, byte [p], then cmp reg, letter. A reader accepts its one-letter names this way."""
    from capstone import x86 as X
    out, now = [], None
    for i in decode(b, a):
        if len(i.operands) != 2:
            continue
        o = i.operands
        if i.id == X.X86_INS_MOVZX and o[1].type == X.X86_OP_MEM and o[1].size == 1 and o[1].mem.base not in (X.X86_REG_RSP, X.X86_REG_RIP):
            now = set()
            out.append(now)
        elif i.id == X.X86_INS_CMP and now is not None and o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_IMM and 32 < o[1].imm < 127:
            now.add(chr(o[1].imm))
    return {''.join(sorted(s)) for s in out if s}


def holds(b, a, how, keys):
    """how: `read` compared letter by letter; `parts` compared in pieces of 2 to 16 letters; `written` stored as a letter or passed as a text; `packed` stored in pieces."""
    if how == 'read':
        found = read(b, a)
        return all(k in found or '?' + k[1:] in found for k in keys)
    if how == 'parts':
        found = pieces(b, a) | set(b.names[a])
        return all(covered(k, {p for p in found if isinstance(p, tuple) or len(p) > 1 and p in k}) for k in keys)
    found = written(b, a) | set(b.names[a])
    return all(k in found or how == 'packed' and packed(b, a, k) for k in keys)
