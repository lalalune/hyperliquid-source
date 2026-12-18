"""Compare the two counter control-flow graphs, without aligning or editing their text."""
import capstone

DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def graph(code, node, fields):
    """Use one-based instruction ordinals local to each full FDE."""
    ins = dict(enumerate(DIS.disasm(code, 0), 1))
    require(len(ins) == (224 if node else 222) and
            sum(q.size for q in ins.values()) == len(code), 'incomplete decode')
    starts = {q.address: i for i, q in ins.items()}
    references = {off: i for i, off in enumerate(fields)}
    labels, edges, refs = {}, {}, []
    for i, q in ins.items():
        op = q.mnemonic
        labels[i] = op + ' ' + q.op_str
        edges[i] = [i+1]
        if op == 'nop':
            labels[i] = None
        elif op.startswith('j'):
            jump = starts.get(int(q.op_str, 0))
            require(jump, 'bad branch')
            if op == 'jmp':
                labels[i], edges[i] = None, [jump]
            else:
                require(op in ('je', 'jne', 'ja', 'jb', 'jae'), 'unexpected branch')
                labels[i] = {'jne': 'je', 'jae': 'jb'}.get(op, op)
                edges[i] = [jump, i+1] if labels[i] == op else [i+1, jump]
        elif op == 'call' or 'rip' in q.op_str:
            pos = q.address + q.size - 4
            require(pos in references, 'unbound reference')
            ref = references[pos]
            refs.append(ref)
            labels[i] = (bytes(q.bytes[:-4]).hex(), ref)
            if ref in (6, 8):  # panic calls
                edges[i] = []
        elif op == 'ret':
            edges[i] = []
    require(refs == list(range(9)), 'reference order')

    def group(start, expected, name):
        for j, text in enumerate(expected):
            k = start+j
            require(labels[k] == text, f'{k}: {labels[k]} != {text}')
            if j:
                require([p for p in edges if k in edges[p]] == [k-1], 'entry inside group')
            labels[k] = name if not j else None

    # Total lives in R13 vs RBX between outer iterations. Both are
    # callee-saved. The running count uses RBX on the inner loop.
    reg = 'r13' if node else 'rbx'
    group(20, ['xor r13d, r13d' if node else 'xor ebx, ebx'], 'zero total')
    group(212 if node else 210, ['mov rax, '+reg], 'return total')
    # RSP+0x48 is the sole spill between the two iterator objects.
    spill = 64 if node else 115
    require([i for i in labels if 'rsp + 0x48]' in str(labels[i])] ==
            ([25, 64] if node else [115, 197]), 'spill accesses')
    group(spill, ['mov qword ptr [rsp + 0x48], '+reg], None)
    acc = 'r13' if node else 'rax'
    group(25 if node else 197, [
        f'mov {acc}, qword ptr [rsp + 0x48]', f'add {acc}, rbx',
        'mov rax, r13' if node else 'mov rbx, rax',
        'mov rcx, 0xffffffffffffffff', 'cmovb rax, rcx', f'cmovb {reg}, rax'
    ], 'saturating add')

    if not node:
        # Entry to the skip loop can reload the tag or use RSI directly.
        # The probe always reloads it. Check the store and direct predecessor.
        require(labels[105] == 'mov qword ptr [rsp], rsi' and
                labels[124] == 'mov rsi, qword ptr [rsp]' and edges[116] == [117, 125],
                'initial skip path')
        # After XOR EBX the unsigned R14 < RBX edge is impossible.
        require(labels[194] == 'xor ebx, ebx' and labels[195] == 'cmp r14, rbx'
                and labels[196] == 'jb' and edges[196] == [221, 197], 'zero path')
        edges[194] = [197]
    else:
        require(labels[112] == 'mov qword ptr [rsp], rsi' and
                labels[132] == labels[149] == 'mov rsi, qword ptr [rsp]'
                and edges[122] == [123, 133], 'skip reloads')
    return ins, labels, edges


def walk(target, source, left, right):
    x, y = graph(target, True, left), graph(source, False, right)
    visited = [set(), set()]

    def follow(g, pos, side):
        seen = set()
        while True:
            require(pos in g[1] and pos not in seen, 'broken fallthrough or empty cycle')
            visited[side].add(pos)
            if g[1][pos] is not None:
                return pos
            seen.add(pos)
            pos, = g[2][pos]

    todo, pairs = [(1, 1)], set()
    while todo:
        a, b = todo.pop()
        a, b = follow(x, a, 0), follow(y, b, 1)
        if (a, b) in pairs:
            continue
        require(x[1][a] == y[1][b], f'path mismatch {a}/{b}: {x[1][a]} vs {y[1][b]}')
        pairs.add((a, b))
        todo.extend(zip(x[2][a], y[2][b], strict=True))
    pads = []
    for g, seen in zip((x, y), visited):
        missing = sorted(set(g[0])-seen)
        require(all(g[0][i].mnemonic == 'nop' for i in missing), 'unchecked instructions')
        pads.append(missing)
    return dict(pairs=sorted(pairs), unreachable_nops=pads)
