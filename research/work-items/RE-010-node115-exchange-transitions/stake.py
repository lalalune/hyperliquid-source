"""Evaluate #115 HIP-3 cooldown and both native calendar callees."""
import random
import struct

import x86_115 as x
from periodic import check


def date_from_day(day):
    # Generate valid inputs using 400-year cycles, including negative years.
    century, day = divmod(day, 146097)
    year = century * 400
    while True:
        leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        if day < 365 + leap:
            return ((year << 13) | ((day + 1) << 4) | (0 if leap else 8)
                    | ((year_start(year) + 3) % 7 + 1)) & 0xffffffff
        year += 1
        day -= 365 + leap


def year_start(year):
    return 365 * year + (year + 3) // 4 - (year + 99) // 100 + (year + 399) // 400


def cooldown(image, patches=None):
    m = x.Machine(image, patches)
    m.real = {0x162a9a0, 0x16290d0}
    for slot, callee in ((0x64e0f78, 0x162a9a0), (0x64e0aa0, 0x16290d0)):
        check(image.relative()[slot] == callee, "calendar callee")
        m.memory.statics[slot] = callee
    check(m.memory.bytes_at(0x4679d0, 12) == struct.pack("<III", 0x7fffd6de, 86399, 999999999),
          "calendar fallback")
    rng = random.Random(115183)
    lo, hi = year_start(-262143), year_start(262143) - 1
    days = [lo, lo + 1, hi - 184, hi - 183, hi - 182, hi]
    for year in (-2000, -400, -1, 0, 1, 1582, 1900, 1969, 1970, 1999, 2000, 2024, 2100, 2400):
        days.extend(year_start(year) + offset for offset in (0, 58, 59, 182, 183, 364))
    days.extend(rng.randint(lo, hi) for _ in range(250))
    for day in days:
        for seconds, nanos in [(0, 0), (86399, 1999999999), (rng.randrange(86400), rng.randrange(10**9))]:
            disabled = date_from_day(day), seconds, nanos
            for delta_day, delta_ns in [(0, -1), (0, 0), (0, 1), (-1, 0), (1, 0)]:
                current_day = min(day + 183 + delta_day, hi)
                ns = min(max(nanos % 10**9 + delta_ns, 0), 999999999)
                now = date_from_day(current_day), seconds, ns
                owner, timestamp = x.HEAP_BASE, x.HEAP_BASE + 0x800
                m.memory.put_bytes(owner + 0x60, struct.pack("<III", *now))
                m.memory.put_bytes(timestamp, struct.pack("<III", *disabled))
                result = m.run(0x2c59360, {x.RDI: owner, x.RSI: timestamp}) & 255
                check(result in (0, 1), "unexpected cooldown result")
                yield "cooldown " + " ".join(map(str, (*now, *disabled))), str(result)


def stake(image, patches=None):
    """Full normal-return gate and collector, all four selector arms.

    Use typed contracts for collection access, account values, memcmp
    and active stake. No date or amount arithmetic in the stubs.
    """
    m = x.Machine(image, patches)
    mem = m.memory
    own = x.HEAP_BASE
    user, out, values = own + 0x5000, own + 0x5100, own + 0x5200
    dex, schema, acct = own + 0x6000, own + 0x7000, own + 0x8000
    sub, key, flags, times = own + 0x9000, own + 0xa000, own + 0xb000, own + 0xc000
    who, other = bytes([1] * 20), bytes([1] * 19 + [2])
    maxval = (1 << 64) - 1
    for slot in (0x64e0f78, 0x64e0aa0, 0x64df480, 0x64df4a0, 0x64e4ea8, 0x64e7b50):
        mem.statics[slot] = image.relative()[slot]

    def pair(cpu, a, b):
        cpu.regs[x.RAX], cpu.regs[x.RDX] = a, b
        cpu.keep_rdx = True

    def token_next(cpu):
        at = cpu.regs[x.RDI]
        mem.write(at, 8, key if tokens else 0)
        mem.write(at + 16, 8, 0)
        if tokens:
            tokens.pop()

    def subaccounts(cpu):
        cpu.regs[x.RAX] = sub

    def value(cpu):
        addr = mem.bytes_at(cpu.regs[x.RSI], 20)
        cpu.regs[x.RAX] = {who: main, other: child}[addr]

    def staking(cpu):
        check(cpu.regs[x.RDI] == own + 0xd88, "staking owner")
        check(mem.bytes_at(cpu.regs[x.RSI], 20) == who, "staking user")
        total.append(cpu.regs[x.R12])
        pair(cpu, present, active)

    def allocate(cpu):
        check(cpu.regs[x.RDI] == 0x20, "collector allocation")
        cpu.regs[x.RAX] = values

    def ignore(cpu):
        pass

    def clear(cpu):
        mem.put_bytes(cpu.regs[x.RDI], bytes(24))

    def compare_address(cpu):
        left, right, count = [cpu.regs[reg] for reg in (x.RDI, x.RSI, x.RDX)]
        check(count == 20, "outcome address length")
        a, b = mem.bytes_at(left, 20), mem.bytes_at(right, 20)
        cpu.regs[x.RAX] = int(a > b) - int(a < b)

    def diagnostic(cpu):
        check(cpu.regs[x.RSI] in (0x6443cd8, 0x643b3e0), "unexpected stake log")

    m.real = {0x235a050, 0x294ceb0, 0x2c58c70, 0x292deb0, 0x2c59360, 0x162a9a0, 0x16290d0,
              0x420e470, 0x4554ae0, 0x42320d0, 0x3d08df0}
    m.calls = {
        0x4559130: lambda c: pair(c, 0, 0),
        0x4716880: subaccounts,
        0x2a8ae60: value, 0x29ec3c0: ignore, 0x451eae0: clear, 0x22c08f0: clear,
        0x2444c50: token_next, 0x24c9340: lambda c: pair(c, int(flag == 2), 0),
        0x24c6380: lambda c: pair(c, int(not timed), 0),
        0x24c53b0: lambda c: pair(c, int(not member), 0),
    }
    m.slots = {mem.statics[0x64e7b50]: staking, mem.statics[0x64df480]: allocate,
               mem.statics[0x64df4a0]: ignore, mem.statics[0x64e4ea8]: diagnostic}
    mem.statics[0x64dfb50] = x.MARK_BASE + 1
    m.slots[x.MARK_BASE + 1] = compare_address
    rng = random.Random(11559480)
    for n in range(1600):
        mem.reset(0xd000)
        mem.put_bytes(own, bytes(0x5000))
        mem.put_bytes(user, who)
        chain, extra = n % 4, (n // 4) % 5
        member, eligible, timed = (rng.randrange(2) for _ in range(3))
        kind, hip, same, flag = rng.randrange(4), rng.randrange(2), rng.randrange(2), rng.randrange(3)
        disabled = (date_from_day(year_start(2024)), 60, 500)
        now = (date_from_day(year_start(2024) + 183), 60, rng.choice([499, 500, 501]))
        denied = int(n % 13 == 0)
        main, child = rng.choice([(0, 0), (20, 1), (1, 1999999999), (0, 2000000001),
                                  (1, maxval), (0, 2000000000)])
        active = rng.choice([0, 50000, 100000, 50000000000000, maxval, rng.getrandbits(48)])
        present = int(n % 7 != 0)
        tokens, total = [1], []
        mem.put_bytes(own + 0x60, struct.pack("<III", *now))
        mem.write(own + 0xb9a, 1, chain)
        mem.put_bytes(own + 0x40a0, struct.pack("<4Q", 1, acct, 0, 1))
        mem.write(acct + 20, 1, denied)
        mem.write(sub + 8, 8, sub + 32)
        mem.write(sub + 16, 8, 1)
        mem.put_bytes(sub + 32 + 24, other)
        mem.write(own + 0x7c8, 8, dex)
        mem.write(own + 0x7d0, 8, 1)
        mem.write(dex + 0x378, 8, 0 if hip else 1 << 63)
        mem.write(dex + 0x4a0, 8, schema)
        mem.write(dex + 0x468, 1, kind)
        mem.put_bytes(dex + 0x45c, struct.pack("<III", *disabled))
        mem.put_bytes(schema + 0x70, who if same else other)
        mem.write(key + 8, 8, 17)
        mem.put_bytes(own + 0x378, struct.pack("<4Q", 1, flags, 0, 1))
        mem.put_bytes(own + 0x358, struct.pack("<4Q", 1, times, 0, 1))
        mem.write(flags + 8, 1, flag)
        mem.put_bytes(times + 8, struct.pack("<III", *disabled))
        # 0x2c58dcd passes owner + 0xd8 and 0x420e49c selects +0x140.
        row = own + 0xc100
        mem.put_bytes(own + 0x218, struct.pack("<4Q", 1, row, 0, 1))
        mem.put_bytes(row, who)
        mem.write(row + 0x18 + 0x4c, 1, eligible)
        m.run(0x2c59480, {x.RDI: out, x.RSI: own, x.RDX: user, x.RCX: extra})
        args = (chain, extra, member, eligible, timed, kind, hip, same, flag, *disabled,
                *now, denied, main, child, active, present)
        yield "stake " + " ".join(map(str, args)), f"{mem.read(out, 2)} {total[0] if total else '-'}"
