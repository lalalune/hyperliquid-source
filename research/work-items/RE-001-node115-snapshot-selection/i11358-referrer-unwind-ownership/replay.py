"""Link the #115 CLI's exceptional continuations using the actual LSDA."""
from pathlib import Path
from runpy import run_path
from struct import unpack_from

lib = run_path(str(Path(__file__).resolve().parents[1] / 'i11358-referrer-storage/replay.py'))
elf, frame, ins, show, slots, destination = (
    lib[k] for k in 'elf frame ins show slots destination'.split())


def uleb(p):
    value = 0
    for shift in range(0, 64, 7):
        b = elf[p]
        p += 1
        value |= (b & 127) << shift
        if b < 128:
            return value, p
    raise ValueError(p)


def relative(p):
    return p + unpack_from('<i', elf, p)[0]


def decode(offset):
    f = 0xca6ed8 + offset
    frame(f)
    start = relative(f + 8)
    end = start + unpack_from('<I', elf, f + 12)[0]
    cie = f + 4 - unpack_from('<I', elf, f + 4)[0]
    if not (elf[cie+8:cie+19] == b'\x01zPLR\0\x01\x78\x10\x07\x9b'):
        raise AssertionError()
    if not (elf[cie+23:cie+25] == b'\x1b\x1b' and elf[f+16] == 4):
        raise AssertionError()
    base = relative(f + 17)
    if not (0x16c2c0 <= base < 0x4303f4):
        raise AssertionError()
    if not (elf[base] == 255 and elf[base+1] in (155, 255)):
        raise AssertionError()
    p = base + 2
    if elf[base+1] == 155:
        _, p = uleb(p)
    if not (elf[p] == 1):
        raise AssertionError()
    size, p = uleb(p+1)
    limit = p + size
    print('LSDA', hex(base), elf[base:limit].hex())
    last = start
    while p < limit:
        lo, p = uleb(p)
        length, p = uleb(p)
        pad, p = uleb(p)
        action, p = uleb(p)
        lo += start
        if not (last <= lo < lo+length <= end):
            raise AssertionError()
        last = lo+length
        if pad:
            pad += start
            if not (start <= pad < end and pad in ins):
                raise AssertionError()
        print(hex(lo), hex(last), hex(pad), action)
        for a in range(lo, last):
            if a in ins and ins[a].mnemonic == 'call':
                if not (a + ins[a].size <= last):
                    raise AssertionError()
                routes[a] = pad, action
    if not (p == limit):
        raise AssertionError()


routes = {}
for fde in (0x48f7dc, 0x3a08c8, 0x4915d0, 0x475038, 0x46e310, 0x46a788):
    decode(fde)
for a, b in [(0x273bc6d, 0x273bd19), (0x14cb790, 0x14cb802),
             (0x2776b70, 0x2776bde), (0x24fbeb0, 0x24fbfb6),
             (0x24af400, 0x24af464), (0x247ccf0, 0x247cd3b)]:
    show(a, b)
for a, route in sorted(routes.items()):
    print('call', hex(a), hex(route[0]), route[1])


def bind(table):
    for call, pad, target in [
            (0x273bc6d, 0x273bcfe, 0x26a4970), (0x273bc87, 0x273bcfe, None),
            (0x14cb7a1, 0x14cb7d2, 0x1553950), (0x273bca1, 0x273bcd4, 0x24fbeb0),
            (0x2776b91, 0x2776bba, 0x24fbeb0), (0x273bc95, 0, 0x247cc70),
            (0x247ccfe, 0x247cd20, 0x24389b0), (0x24fbf1d, 0x24fbf7c, 0x24b66c0),
            (0x24fbf3d, 0x24fbf56, 0x24b66c0), (0x24af41d, 0x24af433, 0x24b66c0)]:
        if not (table[call] == (pad, 0)):
            raise AssertionError()
        if target is not None:
            if not (destination(ins[call]) == target):
                raise AssertionError()
    if not (ins[0x273bc87].op_str == 'qword ptr [rcx]'):
        raise AssertionError()
    for call, target in [(0x273bd06, 0x2776b70), (0x247cd28, 0x2433140),
                         (0x24fbf6c, 0x24b66c0), (0x24fbf8d, 0x24b66c0),
                         (0x24fbf9d, 0x24af400), (0x24af44c, 0x24b66c0)]:
        pad, action = table[call]
        if not (destination(ins[call]) == target and action == 1):
            raise AssertionError()
        if not (destination(ins[pad]) == 0x1680cab):
            raise AssertionError()
    for call in (0x273bcf0, 0x273bcbf, 0x2776bd0, 0x14cb7e4, 0x14cb7f4):
        if not (destination(ins[call]) == 0x635de30):
            raise AssertionError()
    for call in (0x273bd0e, 0x273bcf9, 0x2776bd9, 0x14cb7fd, 0x24fbfa5, 0x247cd30):
        if not (destination(ins[call]) == 0x63f0a50):
            raise AssertionError()
    tail = ins[0x2776bae]
    if not (tail.mnemonic == 'jmp' and slots[tail.address + tail.size + tail.disp] == 0x635de30):
        raise AssertionError()
    if not (ins[0x2776b7b].mnemonic == 'neg' and ins[0x2776b7e].mnemonic == 'jno'):
        raise AssertionError()
    if not (ins[0x2776b7e].op_str == '0x2776b8e'):
        raise AssertionError()
    for shift, scale, reg in [(0x273bcb5, 0x273bcb9, 'rax'), (0x273bce6, 0x273bcea, 'rax'),
                              (0x2776b9f, 0x2776ba3, 'r14'), (0x2776bc6, 0x2776bca, 'r14')]:
        if not (ins[shift].mnemonic == 'shl' and ins[shift].op_str == f'{reg}, 4'):
            raise AssertionError()
        if not (ins[scale].mnemonic == 'lea' and ins[scale].op_str == f'rsi, [{reg} + {reg}*4]'):
            raise AssertionError()
    if not (ins[0x2776b89].op_str == '0x247cc70'):
        raise AssertionError()


# Evaluate only the deque's two spans, stopping at the normal epilogue
# or Resume. Row calls are opaque. Inject one exceptional edge by ordinal.
def walk(cap, head, length, fail):
    pc = 0x24fbebb
    reg = {'rdi': 0}
    fields = {0: cap, 8: 4096, 16: head, 24: length}
    seen = []
    for _ in range(128 + 16*length):
        if pc in (0x24fbf47, 0x24fbfa5):
            if not ((pc == 0x24fbfa5) == (fail >= 0)):
                raise AssertionError()
            if fail >= 0:
                if not (reg['rdi'] == -1):
                    raise AssertionError()
            return seen
        i = ins[pc]
        op = i.mnemonic
        args = i.op_str.split(', ')
        a = args[0]
        nxt = pc+i.size
        if op == 'mov':
            m = i.operands[1]
            if m.type == lib['cs'].CS_OP_MEM:
                reg[a] = fields[reg[i.reg_name(m.mem.base)] + m.mem.disp]
            else:
                reg[a] = reg[args[1]]
        elif op == 'xor':
            if not (a == args[1]):
                raise AssertionError()
            reg[{'eax': 'rax', 'ebx': 'rbx', 'edx': 'rdx', 'r13d': 'r13'}[a]] = 0
        elif op == 'lea':
            m = i.operands[1].mem
            reg[a] = reg[i.reg_name(m.base)] + m.disp + (reg[i.reg_name(m.index)]*m.scale if m.index else 0)
        elif op in ('sub', 'cmp', 'test'):
            b = reg[args[1]] if args[1] in reg else int(args[1])
            delta = reg[a] - b if op != 'test' else reg[a] & b
            if op == 'sub':
                reg[a] = delta % (1 << 64)
        elif op == 'cmovae':
            if delta >= 0:
                reg[a] = reg[args[1]]
        elif op == 'add':
            reg[a] += reg[args[1]]
        elif op == 'shl':
            reg[a] <<= int(args[1])
        elif op in ('inc', 'dec'):
            reg[a] += 1 if op == 'inc' else -1
            delta = reg[a]
        elif op in ('je', 'ja', 'jmp'):
            if op == 'jmp' or (delta == 0 if op == 'je' else delta > 0):
                nxt = int(a, 16)
        elif op == 'call':
            if destination(i) == 0x24af400:
                # Single-failure model, enter remaining slice's normal loop.
                saved = reg.copy()
                nxt = 0x24af408
            else:
                if not (destination(i) == 0x24b66c0):
                    raise AssertionError()
                seen.append(reg['rdi'])
                if len(seen)-1 == fail:
                    nxt, action = routes[pc]
                    if not (not action):
                        raise AssertionError()
                    reg['rax'] = -1
                reg.pop('rdi')
        elif op != 'nop':
            raise AssertionError(pc)
        if nxt == 0x24af427:
            reg = saved
            nxt = 0x24fbfa2
        pc = nxt
    raise AssertionError('loop')


bind(routes)
cases = 0
for capacity in (*range(10), 63, 64):
    heads = range(max(1, capacity)) if capacity < 10 else (0, 1, capacity-1)
    for head in heads:
        for length in range(capacity+1):
            expected = [4096+80*((head+j) % capacity) for j in range(length)]
            for failure in range(-1, length):
                if not (walk(capacity, head, length, failure) == expected):
                    raise AssertionError()
                cases += 1
print('deque cases', cases)
for a, b in [(0x273bc87, 0x273bca1), (0x24fbf1d, 0x24fbf3d),
             (0x273bd06, 0x273bc6d), (0x247ccfe, 0x273bc95)]:
    try:
        bind({**routes, a: routes[b]})
    except AssertionError:
        print('rejected LSDA substitution', hex(a), hex(b))
    else:
        raise AssertionError(a)
for a in (0x24fbf85, 0x24fbf65, 0x24af416):
    old = ins[a]
    changed = bytes(old.bytes[:-1])+b'\x48'
    ins[a] = next(lib['md'].disasm(changed, a))
    if not (any(walk(8, 4, 8, j) != walk(8, 4, 8, -1) for j in range(8))):
        raise AssertionError()
    print('detected stride change', hex(a), old.bytes.hex(), changed.hex())
    ins[a] = old
