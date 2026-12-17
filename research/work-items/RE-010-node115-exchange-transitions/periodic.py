"""Bounded fragments of the #115 begin-block FDE at 0x2bdf8f0."""
import random

import bole_rate115 as x
import funding_rate115 as funding


# (first instruction with milliseconds in rax, period displacement,
#  continuation after store, continuation if skipped)
GUARDS = (
    (0x2bdfad1, 0x4158, 0x2bdfb0a, 0x2bdfb0a),
    (0x2be06e7, 0x4168, 0x2be0732, 0x2be106f),
    (0x2be1153, 0x4178, 0x2be11a0, 0x2be1831),
    (0x2be18d9, 0x4188, 0x2be1917, 0x2be1917),
    (0x2be6664, 0x39b8, 0x2be66b6, 0x2be6ba2),
    (0x2be6c63, 0x41d8, 0x2be6cb5, 0x2be79b4),
    (0x2be7a68, 0x0718, 0x2be7ab5, 0x2be832f),
)
STACK = x.STACK_TOP - 0x1000
OWNER = x.HEAP_BASE + 0x14000
CH = x.HEAP_BASE + 0x19000
EXCLUDED = CH + 0x800
MISSING = CH + 0x1000
MAX = x.MASK[8]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def fragment(m, pc, ends, limit=40):
    for _ in range(limit):
        if pc in ends:
            return pc
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    raise ValueError(f"fragment step limit at {pc:#x}")


def guard(m, index, period, last, millis):
    entry, off, success, skip = GUARDS[index]
    m.regs = [x.POISON] * 16
    m.regs[x.RSP], m.regs[x.RAX] = STACK, millis
    m.memory.write(STACK + 0x18, 8, OWNER)
    m.memory.write(OWNER + off, 8, period)
    m.memory.write(OWNER + off + 8, 8, last)
    end = fragment(m, entry, (success, skip))
    new = m.memory.read(OWNER + off + 8, 8)
    check(m.memory.read(OWNER + off, 8) == period, "period clobbered")
    if success != skip:
        check((new != last) == (end == success), "inconsistent guard continuation")
    return f"{off} {int(new != last)} {new}"


def guards(image):
    m = x.Machine(image)
    for i in range(len(GUARDS)):
        for period in (1, 2, 1000, 3600000, 2**32 - 1, 2**32, 2**63, MAX):
            for now in sorted({0, period - 1, period, min(MAX, period + 1),
                               2**32 - 1, 2**32, 2**63, MAX}):
                for last in sorted({0, max(0, now // period - 1), now // period, MAX}):
                    clocks = (now, MAX - now) if i < 4 else (MAX - now, now)
                    yield (f"guard {i} {period} {last} {clocks[0]} {clocks[1]}",
                           guard(m, i, period, last, now))


def distribution(image, patches=None):
    """Evaluate the single-row loops including read, fallback, and reset.

    A separate evaluator services the rate call using the same synthetic
    collection. The shared map, returned vector and settlement are contracts.
    """
    m = x.Machine(image, patches)
    mem = m.memory
    helper = funding.Harness(image)
    rng = random.Random(10115)
    mem.statics[0x64e7898] = image.relative()[0x64e7898]
    mem.statics[0x64e78a8] = image.relative()[0x64e78a8]

    def read(cpu):
        check(cpu.regs[x.RDI] == funding.SELF, "wrong rate owner")
        case.key = cpu.regs[x.RSI]
        _, (result, _) = helper.run(case)
        check(result[0] in ("some", "none"), "rate helper stopped")
        cpu.regs[x.RAX] = int(result[0] == "some")
        cpu.xmm_result = result[1] if len(result) == 2 else x.POISON

    def insert(cpu):
        check(cpu.regs[x.RDI] == STACK + 0x60, "common map")
        pairs.append((cpu.regs[x.RSI], cpu.xmm[0] & MAX))

    def settle(cpu):
        check(cpu.regs[x.RSI] == CH and cpu.regs[x.R8] == STACK + 0x1f0, "settlement inputs")
        check(cpu.regs[x.RDI] == STACK + 0x3f0, "settlement result")
        check(bytes(mem.heap[:funding.USED]) == before, "premature reset")
        calls.append(len(pairs))
        mem.write(cpu.regs[x.RDI], 8, 0)  # empty result buffer

    m.slots[funding.RATE] = read
    m.calls[0x2dc13a0] = insert
    m.slots[0x44770f0] = settle
    for n in range(400):
        group = (0, 1, 0, 7)[n % 4]
        count = rng.randrange(9)
        count = 1 if n == 0 else count
        base = group * 10000
        keys = sorted(rng.sample(range(base, base + 12), rng.randrange(1, 10)))
        entries = [(k, [funding.to_bits(rng.uniform(-0.1, 0.1))
                        for _ in range(rng.randrange(5))]) for k in keys]
        if n == 0:
            entries = [(0, [funding.to_bits(0.0002), funding.to_bits(0.0004)])]
        excluded = sorted(rng.sample(range(10), n % 5))
        store = "btree" if n % 4 >= 2 else "deque"
        maps = {k: [] for k, _ in funding.MAPS}
        bound = funding.to_bits(0.0005)
        case = funding.Case(f"row {n}", store, entries, base, maps, bound, cap=12, head=10)
        before = helper.fresh(case)
        mem.reset()
        mem.heap[:funding.USED] = before
        m.regs = [x.POISON] * 16
        m.regs[x.RSP], m.regs[x.RBX] = STACK, OWNER
        for addr, value in (
                (STACK + 0x18, OWNER), (STACK + 0x280, 16), (STACK + 0x288, MISSING),
                (STACK + 0x290, 0), (OWNER + 0x3ac8, funding.SELF - 0x18),
                (OWNER + 0x3ad0, 1), (OWNER + 0x7c8, CH), (OWNER + 0x7d0, 1),
                (CH + 0x10, count), (CH + 0x50, group),
                (CH + 0x4c8, EXCLUDED if excluded else 0), (CH + 0x4d0, 0)):
            mem.write(addr, 8, value)
        mem.write(EXCLUDED + 0x62, 2, len(excluded))
        for i, key in enumerate(excluded):
            mem.write(EXCLUDED + 8 + 8 * i, 8, key)
        pairs, calls = [], []
        fragment(m, 0x2bdfbb8, (0x2bdfda9,), 2500)
        missing = [mem.read(MISSING + 8 * i, 8) for i in range(mem.read(STACK + 0x290, 8))]
        fragment(m, 0x2bdfde8, (0x2be01b4,), 2500)
        check(calls == [count], "settlement call order")
        after = bytearray(before)
        root = mem.read(funding.SELF + funding.F_STORE + 8, 8)
        for i in range(len(entries)):
            addr = (root + ((case.head + i) % case.cap) * 32 + 24
                    if store == "deque" else root + 0x70 + 24 * i)
            at = addr - x.HEAP_BASE
            after[at:at+8] = bytes(8)
        check(mem.heap[:funding.USED] == after, "reset touched other bytes")
        args = [group, count, bound, len(excluded), *excluded, len(entries)]
        for key, vec in entries:
            args.extend([key, len(vec), *vec])
        outcome = [len(pairs), *(v for pair in pairs for v in pair), len(missing), *missing,
                   len(entries), *(key for key, _ in entries)]
        yield "distribution " + " ".join(map(str, args)), " ".join(map(str, outcome))
