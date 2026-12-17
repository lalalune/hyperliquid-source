"""Static integer projections for #115 EVM pages. Stop before every external call."""
from itertools import product

from bole_rate115 import (Machine, decode, HEAP_BASE, STACK_TOP, RAX, RBX, RCX, RDX, RSI,
                          RDI, RSP, RBP, R8, R13, R14, R15)
from byte_progress import require

F, V = HEAP_BASE, HEAP_BASE + 0x1000
SP = STACK_TOP - 0x500
MAX = 2**64 - 1
LIMIT = 100_000_000_000


def path(m, pc, *ends):
    for _ in range(70):
        if pc in ends:
            return pc
        if pc not in m.cache:
            row = decode(m.read_code, pc)
            require(row.op not in ('call', 'calli', 'ret'), 'non-local transfer')
            m.cache[pc] = row
        pc = m.step(m.cache[pc])
    raise ValueError('missing exit')


def budget(m, limit, count, lengths):
    # Supply valid decoded values at the exits of the varint readers.
    # No row storage is needed. The last two cases stop before allocation.
    r, put, get = m.regs, m.memory.write, m.memory.read
    r[RSI] = r[R15] = F
    r[RBP] = count
    put(F, 8, 1)
    put(F+8, 8, limit)
    put(F+32, 8, 0)

    def result(status):
        return status, get(F+32, 8)

    def size():
        return path(m, 0x2cd7ac1, 0x2cd7ae9, 0x2cd7ae1) == 0x2cd7ae9

    if path(m, 0x2cd79c1, 0x2cd79e9, 0x2cd79e1) == 0x2cd79e1 or not size():
        return result('limit')
    if path(m, 0x232c16f, 0x232c198, 0x232c1c7) == 0x232c198:
        return result('limit')
    if count != len(lengths)//2:
        return result('missing')
    for k in range(count):
        if path(m, 0x232c24c, 0x232c268, 0x232c36c) != 0x232c268:
            return result('underflow')
        for n in lengths[2*k:2*k+2]:
            r[R14] = n
            if not size() or path(m, 0x232bd8c, 0x232bda8, 0x232bdd1) != 0x232bdd1:
                return result('limit')
    return result('ok')


def total(m, initial, key, value):
    r, put, get = m.regs, m.memory.write, m.memory.read
    r[RSP], r[RBX], r[RDX], r[RAX] = SP, F, V, 0
    put(F+0x6a0, 8, initial)
    put(SP+0x30, 8, V+0x100)
    for i, word in enumerate([V+0x200, key, V+0x300, value]):
        put(V+i*8, 8, word)
    path(m, 0x2adafea, 0x2adb052)
    require([r[x] for x in (RDI, RSI, RDX, RCX, R8)] == [V+0x100, V+0x200, key, V+0x300, value],
            'staged arguments')
    used = get(F+0x6a0, 8)
    admit = path(m, 0x2adb10d, 0x2adbd34, 0x2adb127) == 0x2adbd34
    r[RCX] = F+0x6a0
    other = path(m, 0x2cb04ba, 0x2cb04cd, 0x2cb1437) == 0x2cb04cd
    third = path(m, 0x5a69412, 0x5a69425, 0x5a698f7) == 0x5a69425
    return used, admit, other, third


def cases():
    for lengths in [(), (0, 0), (0, 1), (1, 2), (16, 0), (17, 0), (0, 17), (250, 251),
                    (256, 0), (0, 65536), (0, 0, 0, 0), (0, 17, 0, 0), (64, 0, 3, 2),
                    (0, 0, 9, 8, 0, 0), (250, 251, 0, 0, 0, 32), (1, 2, 3, 4, 5, 6, 7, 8)]:
        limits = set(range(145)) | {4_000_000, MAX}
        for n in [12+len(lengths)*16, 12+sum(lengths)+8*len(lengths)]:
            limits.update((n-1, n, n+1))
        for limit in sorted(limits):
            yield limit, len(lengths)//2, lengths
    for n in (1 << 59, MAX):
        yield MAX, n, ()


def inputs(im, code):
    m = Machine(im)
    d = list(cases())
    expected = [budget(m, *case) for case in d]
    lines = [' '.join(map(str, [limit, count, *lengths, status, used]))
             for (limit, count, lengths), (status, used) in zip(d, expected)]
    tests = list(product([0, LIMIT-35, LIMIT-34, LIMIT-33, LIMIT-32, LIMIT-31, MAX-33, MAX],
                         [0, 1, 2, 3, 251, MAX-32, MAX-31, MAX], [0, 1, 2, 65536, MAX-32, MAX]))
    totals = [total(m, *case) for case in tests]
    for (initial, key, value), (used, a, b, c) in zip(tests, totals):
        require(used == min(MAX, initial+32+key+value), 'charge')
        require(a == b == c == (used < LIMIT), 'submission threshold')
    witnesses = {}
    for fn, params, outputs, pcs in [
        (budget, d, expected, [0x2cd79df, 0x2cd7adf, 0x232c17c, 0x232c189, 0x232c196,
                               0x232c25a, 0x232bd99, 0x232bda6]),
        (total, tests, totals, [0x2adb121, 0x2cb04c7, 0x5a6941f]),
    ]:
        for pc in pcs:
            raw = code[pc].bytes
            idx = int(raw[0] == 15)
            require(raw[idx] >> 4 in (7, 8), 'jcc')
            changed = Machine(im, {pc+idx:raw[idx]^1})
            for case, good in zip(params, outputs):
                value = fn(changed, *case)
                if value != good:
                    witnesses[hex(pc)] = dict(inputs=case, expected=good, changed=value)
                    break
            require(hex(pc) in witnesses, 'control ' + hex(pc))
    for pc, ins in m.cache.items():
        require(ins.next == pc+code[pc].size, 'independent decoding')
    return lines, totals, witnesses
