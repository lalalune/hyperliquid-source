"""Joint walk from entry and paired LSDA pads, offsets relative to each entry."""
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def displacement(i):
    if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
        return i.imm_offset
    if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
        return i.disp_offset
    return None


def branch(i):
    require(len(i.operands) == 1 and i.operands[0].type == X86_OP_IMM, 'local jump')
    return i.operands[0].imm


def paths(key, a, b, left, right):
    todo = [(0, 0)]
    seen, skipped = set(), [set(), set()]
    pairs, landings, differences = [], {}, []
    terminal = {0x2f4, 0x33a, 0x36c} if key == 'scan' else {0x70f, 0x714}

    def skip(ins, pc, side):
        chain = set()
        while True:
            require(pc in ins and pc not in chain, 'invalid branch or cycle')
            i = ins[pc]
            if i.mnemonic not in ('nop', 'jmp'):
                return pc
            chain.add(pc)
            skipped[side].add(pc)
            pc = branch(i) if i.mnemonic == 'jmp' else pc + i.size

    while todo:
        x, y = todo.pop()
        x, y = skip(a, x, 0), skip(b, y, 1)
        if (x, y) in seen:
            continue
        seen.add((x, y))
        i, j = a[x], b[y]
        if key == 'scan' and x == y == 0x91:
            # The length load and error tag write commute across the jump.
            require(i.bytes.hex() == '488b742428' and a[0x96].bytes.hex() == '41bf01000000'
                    and i.bytes == b[0x27c].bytes and a[0x96].bytes == j.bytes
                    and skip(b, 0x97, 1) == 0x27c, 'error exit')
            pairs.extend([(x, 0x27c), (0x96, y)])
            todo.append((0x9c, 0x281))
            continue
        if key == 'directory' and x == y == 0x542:
            # Two extra flag-preserving copies before the object tag branch.
            require(j.bytes == a[0x564].bytes and b[0x545].bytes == a[0x567].bytes
                    and (j.mnemonic, j.op_str) == ('mov', 'rcx, r15')
                    and (b[0x545].mnemonic, b[0x545].op_str) == ('mov', 'rsi, r14')
                    and i.mnemonic == b[0x548].mnemonic == 'jne'
                    and branch(i) == 0x564 and branch(b[0x548]) == 0x578, 'fallback')
            pairs.extend([(0x564, y), (0x567, 0x545), (x, 0x548)])
            todo.extend([(0x56a, 0x578), (0x544, 0x54a)])
            continue
        pairs.append((x, y))
        if i.group(cs.CS_GRP_JUMP):
            require(j.group(cs.CS_GRP_JUMP), 'conditional')
            target, fall = branch(j), y + j.size
            if i.mnemonic != j.mnemonic:
                require({i.mnemonic, j.mnemonic} == {'je', 'jne'}, 'branch predicate')
                target, fall = fall, target
            todo.extend([(branch(i), target), (x + i.size, fall)])
            continue
        at = displacement(i)
        require(at == displacement(j), 'operand position')
        if at is None:
            require(i.bytes == j.bytes, f'{key} instruction {x:#x} / {y:#x}')
        else:
            require(at + 4 == i.size == j.size and i.bytes[:at] == j.bytes[:at]
                    and j.bytes[at:] == bytes(4), 'non-relocated bytes')
        if i.mnemonic == 'call':
            l, r = left[x], right[y]
            require(l['action'] == r['action'], 'LSDA action')
            u, v = l['landing'], r['landing']
            if bool(u) != bool(v):
                differences.append((x, y, u, v))
            elif u:
                require(landings.setdefault(u, v) == v, 'inconsistent landing')
                todo.append((u, v))
            else:
                require(u == v, 'no row vs explicit zero')
            if x in terminal:
                continue
        if i.mnemonic not in ('ret', 'ud2'):
            todo.append((x + i.size, y + j.size))

    require(differences == ([(0xa6, 0x28b, 0x2fa, 0)] if key == 'scan' else []), 'LSDA delta')
    require(len(landings) == len(set(landings.values())) == (5 if key == 'scan' else 6), 'pads')
    for side, ins in enumerate((a, b)):
        unseen = set(ins) - {p[side] for p in pairs} - skipped[side]
        require(all(ins[pc].mnemonic == 'nop' for pc in unseen), 'unreached instructions')
    calls = [(x, y) for x, y in pairs if x in left]
    require(sorted(x for x, _ in calls) == sorted(left)
            and sorted(y for _, y in calls) == sorted(right), 'call pairing')
    return pairs, sorted(landings.items()), differences
