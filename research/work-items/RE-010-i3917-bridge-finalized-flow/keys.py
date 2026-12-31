"""Trace both deposit signer keys on ordinary CFG edges in two linked bodies."""
import argparse
from collections import deque
import json

from capstone import CS_AC_WRITE, x86 as x

from signers import DEPOSIT, HERE, ROOT, Image, decode, digest, provenance, reject, require, v

# Registers store tuples of byte origins. Integers key stack bytes. A pointer
# is represented by eight identical tuples (base, offset) until overwritten.
ALIASES = {"rflags": "eflags"}
for group in ('rax eax ax al', 'rbx ebx bx bl', 'rcx ecx cx cl', 'rdx edx dx dl',
              'rsi esi si sil', 'rdi edi di dil', 'rbp ebp bp bpl', 'rsp esp sp spl'):
    for alias in group.split():
        ALIASES[alias] = group.split()[0]
for n in range(8, 16):
    for suffix in ('d', 'w', 'b'):
        ALIASES[f'r{n}{suffix}'] = f'r{n}'
SAVED = {'rbp', 'rbx', 'r12', 'r13', 'r14', 'r15'}


def pointer(space, offset):
    return ((space, offset),)*8


def address(state, i, op):
    m = op.mem
    if m.index or m.segment:
        return None
    if m.base == x.X86_REG_RSP:
        return ('stack', m.disp)
    data = state.get(i.reg_name(m.base), ())
    if len(data) == 8 and isinstance(data[0], tuple) and data == data[:1]*8:
        space, offset = data[0]
        return space, offset + m.disp
    return None


def read(state, i, op):
    if op.type == x.X86_OP_REG:
        name = i.reg_name(op.reg)
        return state.get(ALIASES.get(name, name), (None,)*16)[:op.size]
    if op.type == x.X86_OP_IMM:
        return tuple((op.imm >> (8*k)) & 255 for k in range(op.size))
    addr = address(state, i, op)
    if addr and addr[0] == 'stack':
        return tuple(state.get(addr[1]+k) for k in range(op.size))
    return (None,)*op.size


def transfer(state, i, default):
    """Keep only known bytes. Calls preserve local signer slots by assumption."""
    new = state.copy()
    op, args = i.mnemonic, i.operands
    if op == 'call':
        new = {k: val for k, val in state.items() if isinstance(k, int) or k in SAVED}
        if i.address == default:
            new['rax'] = pointer('votes', 0)
        return new
    for r in i.regs_access()[1]:
        name = i.reg_name(r)
        reg = ALIASES.get(name, name)
        require(reg != 'rsp', 'unexpected stack adjustment')
        new.pop(reg, None)
    if op == 'cmp' and args[0].size == 1 and args[1].type == x.X86_OP_IMM:
        val, = read(state, i, args[0])
        if type(val) is int:
            new['eflags'] = val == args[1].imm
    if op not in ('lea', 'mov', 'movzx', 'movdqa', 'movdqu', 'movaps', 'movups'):
        require(not any(a.type == x.X86_OP_MEM and a.access & CS_AC_WRITE for a in args),
                'unmodeled memory write')
        return new
    dst, src = args
    if op == 'lea':
        loc = address(state, i, src)
        data = pointer(*loc) if loc and dst.size == 8 else (None,)*dst.size
    else:
        data = read(state, i, src)
        if op == 'movzx':
            data += (0,)*(dst.size-len(data))
    require(len(data) == dst.size, 'transfer width')
    if dst.type == x.X86_OP_REG:
        name = i.reg_name(dst.reg)
        reg = ALIASES.get(name, name)
        if dst.size <= 2:
            data += state.get(reg, (None,)*8)[dst.size:]
        elif dst.size == 4:
            data += (0,)*4
        if any(k is not None for k in data):
            new[reg] = data
    else:
        addr = address(state, i, dst)
        if addr and addr[0] == 'stack':
            for k, value in enumerate(data, addr[1]):
                if value is None:
                    new.pop(k, None)
                else:
                    new[k] = value
        else:
            # After insertion the code also writes into record.status and
            # cloned storage. No unknown pointer store before insertion.
            require(i.address >= (0xa6d if default == 0x99b else 0x9fa), 'unknown store')
    return new


def walk(code, node, initial, start, stop):
    """Join at instruction boundaries, retaining only agreed register/stack values."""
    back, default = (0x171, 0x99b) if node else (0x151, 0x922)
    states = {start: initial}
    queue = deque([start])
    while queue:
        pc = queue.popleft()
        if pc in (back, stop) or pc in ((0xef6, 0xf05) if node else (0xe89, 0xe98)):
            continue
        require(pc in code and pc < stop, 'outside signer loop')
        i = code[pc]
        out = transfer(states[pc], i, default)
        dest = [pc+i.size]
        if i.mnemonic.startswith('j'):
            require(i.operands[0].type == x.X86_OP_IMM, 'indirect jump')
            taken = i.operands[0].imm
            if i.mnemonic == 'jmp':
                dest = [taken]
            elif i.mnemonic in ('je', 'jne') and 'eflags' in out:
                if out['eflags'] == (i.mnemonic == 'je'):
                    dest = [taken]
            else:
                dest.append(taken)
        for d in dest:
            if d in states:
                merged = {k: a for k, a in states[d].items() if out.get(k) == a}
                if merged == states[d]:
                    continue
                states[d] = merged
            else:
                states[d] = out
            queue.append(d)
    return states


def origins(state, offset, size):
    return [state.get(k) for k in range(offset, offset+size)]


def case(code, node, first, second):
    staged = provenance(code, node, first, second)
    slot, tag, start, stop, back, buf, tally, insert = (
        (0x290, 7, 0xe6, 0xd76, 0x171, 0x250, 0x8a7, [0xa3a, 0x9fb]) if node else
        (0x2a0, 15, 0xd2, 0xd03, 0x151, 0x220, 0x82d, [0x9c7, 0x985]))
    state = {'rsi': (0 if first else 2,) + (None,)*7, tag: 1 if second else 2}
    for base, name in [(slot, 'first_slot'), (0x200, 'second_slot')]:
        state.update({k: f'in+{a}' for k, a in enumerate(staged[name], base) if a is not None})
    steps = []
    for kind in [k for k, active in enumerate([first, second]) if active] + [None]:
        states = walk(code, node, state, start, stop)
        if kind is None:
            require(stop in states and back not in states and tally not in states
                    and not set(insert).intersection(states), 'iterator exhaustion')
            break
        require(stop not in states and back in states and tally in states
                and insert[kind] in states and insert[1-kind] not in states, 'signer routing')
        key = [f'in+{a}' for a in (range(34, 54) if kind else range(1, 33))]
        current = states[tally]
        require(current.get(buf-1) == kind and origins(current, buf, len(key)) == key, 'tally key')
        base = 0x20 if node else 0x40
        require(current.get('rdi') == pointer('stack', base)
                and tuple(origins(current, base+0x48, 8)) == pointer('stack', buf-1), 'tally pointer')
        whole = origins(current, buf, 32)
        if kind:
            require(whole[20:] == ([f'in+{a}' for a in range(21, 33)] if first else [None]*12),
                    'unused suffix')
        at = states[insert[kind]]
        offset = ([0x3b0, 0x2d0] if node else [0x3a0, 0x280])[kind]
        require(at.get('rdi') == pointer('votes', 32*kind) and at.get('rsi') == pointer('stack', offset)
                and origins(at, offset, len(key)) == key, 'insertion operands')
        steps.append(dict(tag=kind, reached=len(states), tally_slot=whole, call=insert[kind],
                          votes_offset=32*kind, key_offset=offset, key=key))
        # Resume on the other side of the loop cut, using the common state
        # from all ordinary back edges, including paths bypassing insertion.
        state = transfer(states[back], code[back], -1)
        start = back + code[back].size
    return dict(first=first, second=second, steps=steps, exhausted=True)


def trace(body, node):
    code = decode(body, 0)
    return [case(code, node, a, b) for a in (0, 1) for b in (0, 1)]


def check(body, node, info):
    require(digest(body) == info['sha256'], 'body drift')
    start = info['unwind']['start']
    code = decode(body, 0)
    calls = ([0x8a7, 0x99b, 0x9fb, 0xa3a] if node else [0x82d, 0x922, 0x985, 0x9c7])
    targets = ([0x4352bd0, 0x3f178b0, 0x3ce23d0, 0x3cdf6b0] if node
               else [0x807a0, 0x73080, 0x75e20, 0x76280])
    for pc, dst in zip(calls, targets, strict=True):
        i = code[pc]
        require(i.mnemonic == 'call' and i.operands[0].type == x.X86_OP_IMM
                and start + i.operands[0].imm == dst, 'direct target')
    cases = trace(body, node)
    offsets = ([0x1b4, 0x1fc, 0x206, 0x270, 0x59b, 0x5bb, 0x88e, 0x9d8, 0x9f3, 0xa18, 0xa32]
               if node else [0x189, 0x1c0, 0x238, 0x52b, 0x534, 0x811, 0x962, 0x97d, 0x9a5, 0x9bf])
    changes = []
    for pc in offsets:
        i = code[pc]
        require(i.disp_size, 'expected displacement')
        changes.append((pc, pc+i.disp_offset))
    for pc in ([0x1d2, 0x9c9, 0xa05] if node else [0x1a6, 0x950, 0x98f]):
        i = code[pc]
        require(i.mnemonic == 'cmp' and i.imm_size == 1, 'expected compare')
        changes.append((pc, pc+i.imm_offset))
    for _, off in changes:
        bad = bytearray(body)
        bad[off] ^= 1
        reject(trace, bad, node)
    spans = ([(0x171, 0x212), (0x596, 0x5e2), (0x88e, 0x8ac), (0x99b, 0xa3f)] if node else
             [(0x151, 0x1d7), (0x526, 0x556), (0x811, 0x832), (0x922, 0x9cc)])
    instructions = [[hex(start+pc), i.bytes.hex(), i.mnemonic,
                     hex(start+i.operands[0].imm) if i.mnemonic == 'call' or i.mnemonic.startswith('j')
                     else i.op_str] for pc, i in code.items()
                    if any(lo <= pc < hi for lo, hi in spans)]
    return dict(start=start, sha256=digest(body), cases=cases, calls=list(zip(calls, targets)),
                rejected_bit_flips=changes, instructions=instructions)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    image = Image(data, True)
    require(image.frames[DEPOSIT]['end'] == DEPOSIT+3933, 'node FDE')
    prior = json.loads((HERE/'signers.json').read_text())
    record = dict(target_sha256=v.SHA)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    require(prior['target_sha256'] == v.SHA and prior['node']['unwind']['start'] == DEPOSIT,
            'wrong signer record')
    for name, body in [('node', image.read(DEPOSIT, 3933)), ('probe', (HERE/'signers.bin').read_bytes())]:
        row = check(body, name == 'node', prior[name])
        record[name] = row
        print(name, hex(row['start']), len(body), 'bytes, rejected', len(row['rejected_bit_flips']),
              'changed displacements and discriminants')
        print('Potential insert sites by iteration, conditional on membership and vote checks')
        for case_row in row['cases']:
            print(case_row['first'], case_row['second'],
                  [(hex(row['start']+s['call']), len(s['key'])) for s in case_row['steps']], 'then exit')
    out = (json.dumps(record, indent=1, sort_keys=True)+'\n').encode()
    if args.write:
        (HERE/'keys.json').write_bytes(out)
    require(out == (HERE/'keys.json').read_bytes(), 'record drift')


if __name__ == '__main__':
    main()
