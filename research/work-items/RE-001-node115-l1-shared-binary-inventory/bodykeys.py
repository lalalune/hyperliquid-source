"""Find names that a function handles in parts: field names stored by several moves, compared by several words, or read byte by byte.

scan.py keeps only names that stand whole in one operand. A derived writer or reader often holds none of its keys that way, and a rule that looks
for whole keys then misses it. The byte-by-byte reader is that of RE-001-node115-vaults-binary-inventory; the rest is new. Nothing here reads the
registry. New code, MIT.
"""
import re

IDENT = re.compile(rb'[A-Za-z_][A-Za-z0-9_]*')
GAP = 14  # instructions between two parts of one name


def _runs(parts):
    """[(place, bytes)] -> the byte strings they form together; parts may overlap if they agree."""
    out, text, at = [], b'', None
    for place, data in sorted(parts, key=lambda x: (x[0], -len(x[1]))):
        if at is not None and place <= at + len(text) and text[place - at:place - at + len(data)] == data[:max(0, at + len(text) - place)]:
            text += data[at + len(text) - place:]
        else:
            if text:
                out.append(text)
            at, text = place, data
    return out + [text] if text else out


def pieces(code, image):
    """Names of the body: `s:` stored in parts, `c:` compared in parts, `b:` compared byte by byte (`?` for a first letter that a switch read)."""
    from capstone import x86 as X
    held, loaded, groups, out = {}, {}, [], []

    def add(kind, k, mem, data):
        key = kind, mem.base, mem.index, mem.scale
        for g in groups[-6:]:
            if g[0] == key and k - g[1] <= GAP and not any(p < mem.disp + len(data) and mem.disp < p + len(d) and (kind == 's' or p == mem.disp) for p, d in g[2]):
                g[1] = k
                g[2].append((mem.disp, data))
                return
        groups.append([key, k, [(mem.disp, data)]])

    text = ''
    for k, i in enumerate(code):
        ops = i.operands
        if len(ops) < 2:
            if ops and ops[0].type == X.X86_OP_REG and ops[0].access & 2:
                held.pop(i.reg_name(ops[0].reg), None)
            continue
        a, b = ops[0], ops[1]
        if i.id == X.X86_INS_CMP and a.type == X.X86_OP_MEM and a.size == 1 and b.type == X.X86_OP_IMM and not a.mem.index and a.mem.base not in (X.X86_REG_RIP, X.X86_REG_RSP) and 32 <= b.imm < 127:
            if a.mem.disp == 0 or a.mem.disp == 1 != len(text):
                text = '?' * a.mem.disp
            if a.mem.disp == len(text):
                text += chr(b.imm)
                if len(text) > 1:
                    if out and out[-1] == 'b:' + text[:-1]:
                        out.pop()
                    out.append('b:' + text)
            else:
                text = ''
        if a.type == X.X86_OP_MEM and a.mem.base != X.X86_REG_RIP and i.id in (X.X86_INS_MOV, X.X86_INS_CMP, X.X86_INS_MOVUPS, X.X86_INS_MOVAPS, X.X86_INS_MOVDQU, X.X86_INS_MOVDQA):
            data = (b.imm & (1 << 8 * a.size) - 1).to_bytes(a.size, 'little') if b.type == X.X86_OP_IMM else held.get(b.reg, b'')[:a.size] if b.type == X.X86_OP_REG else b''
            if len(data) == a.size and (a.size > 1 or i.id != X.X86_INS_CMP):
                add('c' if i.id == X.X86_INS_CMP else 's', k, a.mem, data)
            continue
        if a.type != X.X86_OP_REG:
            continue
        r = _wide(i, a.reg)
        if i.id in (X.X86_INS_XOR, X.X86_INS_CMP) and b.type == X.X86_OP_MEM and b.mem.base != X.X86_REG_RIP and len(held.get(a.reg, b'')) >= b.size:
            add('c', k, b.mem, held[a.reg][:b.size])
        elif i.id in (X.X86_INS_XOR, X.X86_INS_CMP, X.X86_INS_SUB) and b.type == X.X86_OP_IMM and r in loaded:
            add('c', k, loaded[r][0], (b.imm & (1 << 8 * a.size) - 1).to_bytes(a.size, 'little')[:loaded[r][1]])
        elif i.id in (X.X86_INS_XOR, X.X86_INS_CMP) and b.type == X.X86_OP_REG and (r in loaded and b.reg in held or _wide(i, b.reg) in loaded and a.reg in held):
            (m, n), data = (loaded[r], held[b.reg]) if r in loaded and b.reg in held else (loaded[_wide(i, b.reg)], held[a.reg])
            add('c', k, m, data[:n])
        elif i.mnemonic in ('pcmpeqb', 'vpcmpeqb') and ops[-1].type == X.X86_OP_MEM and ops[-1].mem.base == X.X86_REG_RIP and r in loaded:
            to = i.address + i.size + ops[-1].mem.disp
            if image.inside('.rodata', to, 16):
                add('c', k, loaded[r][0], image.read('.rodata', to, 16))
        if i.id == X.X86_INS_CMP:
            continue
        for x in [n for n in held if _wide(i, n) == r]:
            del held[x]
        loaded.pop(r, None)
        if i.id in (X.X86_INS_MOV, X.X86_INS_MOVABS) and b.type == X.X86_OP_IMM:
            data = (b.imm & (1 << 64) - 1).to_bytes(8, 'little')
            for x in _parts(i, a.reg):
                held[x] = data
        elif i.id in (X.X86_INS_MOVUPS, X.X86_INS_MOVAPS, X.X86_INS_MOVDQU, X.X86_INS_MOVDQA) and b.type == X.X86_OP_MEM and b.mem.base == X.X86_REG_RIP:
            to = i.address + i.size + b.mem.disp
            if image.inside('.rodata', to, 16):
                held[a.reg] = image.read('.rodata', to, 16)
        elif i.id in (X.X86_INS_MOV, X.X86_INS_MOVZX, X.X86_INS_MOVUPS, X.X86_INS_MOVDQU) and b.type == X.X86_OP_MEM and b.mem.base != X.X86_REG_RIP:
            loaded[r] = b.mem, b.size
    for (kind, *_), _, parts in groups:
        for run in _runs(parts):
            for m in IDENT.finditer(run):
                if len(m[0]) > 1 or m.start() and run[m.start() - 1] in (0xa1, 0x22):
                    out.append(kind + ':' + m[0].decode())
    return tuple(dict.fromkeys(out))


FAMILY = {}


def _wide(i, reg):
    """One name for all sizes of a general register."""
    if reg not in FAMILY:
        n = i.reg_name(reg)
        if re.fullmatch(r'r\d+[bwd]?', n):
            n = re.match(r'r\d+', n)[0]
        elif re.fullmatch(r'[re]?([abcd])[xl]|[abcd]h', n):
            n = 'r' + n.lstrip('re')[0] + 'x' if n[-1] in 'xl' and n[-2] in 'abcd' else 'r' + n[0] + 'x'
        elif re.fullmatch(r'[re]?(si|di|bp|sp)l?', n):
            n = 'r' + re.sub(r'^[re](?=(si|di|bp|sp))', '', n)[:2]
        FAMILY[reg] = n
    return FAMILY[reg]


SIZES = {}


def _parts(i, reg):
    """Every register that holds the low bytes of this one."""
    if not SIZES:
        from capstone import x86 as X
        for x in range(1, X.X86_REG_ENDING):
            n = i.reg_name(x)
            if n and re.fullmatch(r'[re]?[abcd]x|[abcd]l|[re]?(si|di|bp)l?|r\d+[bwd]?', n):
                SIZES.setdefault(_wide(i, x), []).append(x)
    return SIZES.get(_wide(i, reg), [reg])


def covered(found, key):
    """Do parts of the body cover the key? One last letter may be missing: a single byte beside a longer part is not kept as a name."""
    seen = [False] * len(key)
    for t in found:
        kind, _, t = t.partition(':')
        if kind == 'b':
            t = t.lstrip('?')
            if t and (key == t or key[1:] == t):
                return True
            continue
        at = key.find(t) if len(t) > 1 else -1
        while at >= 0:
            seen[at:at + len(t)] = [True] * len(t)
            at = key.find(t, at + 1)
    return len(key) > 2 and all(seen[:-1])


def holds(found, keys):
    """Does a body with these pieces hold every key?"""
    return all(covered(found, k) for k in keys)
