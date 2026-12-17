"""Local byte provenance for the two straight-line decoders. No concrete inputs."""
import capstone as cs


def require(ok, message):
    if not ok:
        raise ValueError(message)


# Call-result tag width, distinguished value, and whether equality means failure.
TAGS = {'sig': (4, 1, True), 'opt': (8, 3, True)}
SIZES = {'sig': 80, 'opt': 120}
HEART = ('sig', 'address', 'round', 'code', 'signed', 'height', 'opt')
PAIR = ('sig', 'first', 'second', 'code', 'height')
# Destination, call, source offset and byte width on the success edge.
STORES = {
    HEART: [(0, 'opt', 0, 120), (120, 'round', 8, 8), (128, 'signed', 8, 8),
            (136, 'height', 8, 8), (144, 'address', 1, 20), (164, 'code', 4, 4),
            (168, 'sig', 8, 65)],
    PAIR: [(8, 'sig', 8, 65), (80, 'height', 8, 8), (88, 'first', 1, 20),
           (108, 'second', 1, 20), (128, 'code', 4, 4)]
}


def labels(role, start, size):
    return [(role, i) for i in range(start, start + size)]


def register(name):
    for root, names in [('rax', 'eax ax al'), ('rbx', 'ebx bx bl'), ('rcx', 'ecx cx cl'),
                        ('rdx', 'edx dx dl'), ('rsi', 'esi si sil'), ('rdi', 'edi di dil'),
                        ('rbp', 'ebp bp bpl')]:
        if name in names.split():
            return root
    if name.startswith('r') and name[1:-1].isdigit() and name[-1] in 'dwb':
        return name[:-1]
    return name


def trace(ins, seq, failure=None, budget='off'):
    # Only track data origins. Model each call by its output labels, never enter a callee.
    regs = {'rsp': [('stack', 0)], 'rsi': [('decoder', 0)], 'rdi': [('out', 0)]}
    memory = {}
    for off, name in [(8, 'limit'), (32, 'counter')]:
        for k in range(8):
            memory['decoder', off+k] = (name, k)
    pc = min(ins)
    seen, calls, tests = set(), [], []
    limit_checks = []
    condition = None

    def address(op):
        base = i.reg_name(op.mem.base)
        require(not op.mem.index and base in regs, 'unknown base '+base)
        space, off = regs[base][0]
        require(space in ('stack', 'out', 'decoder'), 'escaped pointer')
        return space, off + op.mem.disp

    def read(op):
        if op.type == cs.CS_OP_REG:
            name = register(i.reg_name(op.reg))
            return regs.get(name, [None]*16)[:op.size]
        if op.type == cs.CS_OP_IMM:
            return [(op.imm >> (8*k)) & 255 for k in range(op.size)]
        space, off = address(op)
        return [memory.get((space, off+k)) for k in range(op.size)]

    def write(op, source):
        data = (source + [0]*op.size)[:op.size]
        if op.type == cs.CS_OP_REG:
            name = register(i.reg_name(op.reg))
            if op.size == 4:
                data += [0]*4
            regs[name] = data + regs.get(name, [None]*16)[len(data):]
        else:
            space, off = address(op)
            for k, token in enumerate(data):
                memory[space, off+k] = token

    while True:
        require(pc in ins and pc not in seen, 'invalid path')
        seen.add(pc)
        i = ins[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands
        if op == 'ret':
            break
        if op in ('push', 'pop') or (op in ('add', 'sub') and i.reg_name(args[0].reg) == 'rsp'):
            continue  # all stack offsets are relative to the fixed frame
        if op in ('mov', 'movzx', 'movaps', 'movups'):
            write(args[0], read(args[1]))
        elif op == 'lea':
            write(args[0], [address(args[1])])
        elif op == 'xor':
            require(args[0].reg == args[1].reg, 'xor')
            write(args[0], [0])
        elif op in ('shl', 'shr'):
            require(args[1].imm % 8 == 0, 'sub-byte shift')
            n = args[1].imm // 8
            value = read(args[0])
            write(args[0], [0]*n+value if op == 'shl' else value[n:])
        elif op == 'or':
            merged = []
            for a, b in zip(read(args[0]), read(args[1]), strict=True):
                require(a == 0 or b == 0, 'overlap')
                merged.append(b if a == 0 else a)
            write(args[0], merged)
        elif op == 'call':
            role = seq[len(calls)]
            space, off = regs['rdi'][0]
            require(space == 'stack' and regs['rsi'][0] ==
                    ('decoder', 16 if role == 'signed' else 0), 'call ABI')
            if role == 'signed':
                require(regs['rdx'][:4] == [0]*4, 'endian')
            for k in range(SIZES.get(role, 32)):
                memory[space, off+k] = (role, k)
            for reg in 'rax rcx rdx rsi rdi r8 r9 r10 r11'.split()+['xmm'+str(j) for j in range(16)]:
                regs.pop(reg, None)
            calls.append(role)
        elif op == 'cmp':
            if args[0].type == cs.CS_OP_MEM and address(args[0]) == ('decoder', 0):
                require(args[0].size == 4 and args[1].imm == 1, 'mode')
                limit_checks.append('mode')
                condition = ('jne', budget == 'off')
            elif args[1].type == cs.CS_OP_IMM and args[1].imm == -9:
                require(read(args[0]) == labels('counter', 0, 8), 'overflow')
                limit_checks.append('overflow')
                condition = ('ja', budget == 'overflow')
            elif args[1].type == cs.CS_OP_REG:
                require(read(args[0]) == labels('charged', 0, 8) and
                        read(args[1]) == labels('limit', 0, 8), 'limit')
                limit_checks.append('limit')
                condition = ('jbe', budget == 'within')
            else:
                role = calls[-1]
                width, value, err = TAGS.get(role, (1, 18, False))
                require(args[1].imm == value and read(args[0]) == labels(role, 0, width), 'tag '+role)
                tests.append(role)
                condition = ('eq', (failure == role) == err)
        elif op == 'add':
            require(args[1].imm == 8 and read(args[0]) == labels('counter', 0, 8), 'charge')
            write(args[0], labels('charged', 0, 8))
        elif op == 'jmp':
            pc = args[0].imm
        elif op in ('je', 'jne', 'ja', 'jbe'):
            require(condition is not None, "missing comparison")
            kind, take = condition
            if kind == 'eq':
                require(op in ('je', 'jne'), 'tag branch')
                take = take == (op == 'je')
            else:
                require(op == kind, 'limit branch')
            if take:
                pc = args[0].imm
            condition = None
        else:
            raise ValueError(i.mnemonic+' '+i.op_str)
    result = [memory.get(('out', k)) for k in range(240)]
    if budget in ('overflow', 'over'):
        require(calls == list(HEART[:4]) and result[8] == 2, 'budget error')
    elif failure:
        require(calls == list(seq[:seq.index(failure)+1]), 'short circuit')
        src = 8 if failure in TAGS else 0
        require(result[8:40] == labels(failure, src, 32), 'error origin '+failure)
    else:
        require(calls == list(seq), 'missing call')
        for dest, role, offset, n in STORES[seq]:
            require(result[dest:dest+n] == labels(role, offset, n), 'output '+role)
    if seq == PAIR or failure or budget in ('overflow','over'):
        tag = 3 if seq == HEART else int(bool(failure))
        require(result[:8] == [tag]+[0]*7, 'output tag')
    require(set(tests) == set(calls), 'untested call')
    if seq == HEART and len(calls) >= 4 and failure != 'code':
        expected = ['mode','overflow','limit'][:{'off':1, 'overflow':2}.get(budget,3)]
        require(limit_checks == expected, 'budget branches')
        final = 'charged' if budget in ('over','within') else 'counter'
        require([memory['decoder',32+j] for j in range(8)] == labels(final,0,8), 'meter store')
    return dict(calls=calls, tests=tests, budget=limit_checks, instructions=len(seen))


def paths(ins, seq):
    out = {'success':trace(ins, seq)}
    for role in seq:
        out[role] = trace(ins, seq, role)
    if seq == HEART:
        for case in ('overflow','over','within'):
            out[case] = trace(ins, seq, budget=case)
    return out
