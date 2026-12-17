"""Selected timed calls and first-DEX oracle eligibility in the #115 begin-block FDE."""
import math
import random
import struct

import x86_115 as x
from periodic import check, STACK, OWNER, CH, MAX
from stake import date_from_day, year_start


def fragment(m, pc, *ends):
    for _ in range(3000):
        if pc in ends:
            check(m.regs[x.RSP] == STACK, "fragment stack")
            return pc
        # x86_115 lacks SHLD rdi,rax,cl here. The immediately following XOR
        # overwrites flags. Require both encodings before evaluating the shift.
        if pc == 0x15eda7e:
            check(m.read_code(pc, 6).hex() == "480fa5c731f6", "SHLD sequence")
            shift = m.regs[x.RCX] & 63
            pair = (m.regs[x.RDI] << 64) | m.regs[x.RAX]
            m.regs[x.RDI] = (pair << shift >> 64) & MAX
            pc += 4
            continue
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        try:
            pc = m.step(m.cache[pc])
        except Exception as exc:
            raise ValueError(hex(pc)) from exc
    raise ValueError(f"fragment limit at {pc:#x}")


def reset(m):
    m.memory.reset(0x20000)
    m.regs = [x.POISON] * 16
    m.regs[x.RSP] = STACK
    m.memory.write(STACK + 0x18, 8, OWNER)
    m.memory.write(OWNER + 0x7c8, 8, CH)


def fields(values):
    return " ".join(map(str, values))


def maintenance(image, patches=None):
    m = x.Machine(image, patches)
    mem = m.memory
    ctx = x.HEAP_BASE + 0x1000
    rng = random.Random(115422)
    slots = [OWNER + 0x3a00 + i * 64 for i in range(3)]

    def observe(name):
        def hook(cpu):
            arg, aux = cpu.regs[x.RDI], cpu.regs[x.RSI]
            check(mem.bytes_at(mem.read(arg, 8), mem.read(arg + 8, 8)) == name, "call name")
            if name == b"gas_auction_restart":
                index = slots.index(mem.read(aux + 8, 8))
            elif name == b"reset_recent_ois":
                index = 4 + rows.index(mem.read(aux, 8) - 0x4f0)
            else:
                index = 3
            observed.append(f"{index}={mem.read(arg + 32, 1)}")
        return hook

    m.calls = {0x422cff0: observe(b"gas_auction_restart"),
               0x422dbb0: observe(b"validator_l1_vote_tracker_prune_expired"),
               0x4229fe0: observe(b"reset_recent_ois")}
    for i in range(384):
        reset(m)
        observed = []
        rows = [CH + j * 0x510 for j in range(i % 6)]
        mem.write(OWNER + 0x7d0, 8, len(rows))
        year = rng.choice([-2, 1969, 1970, 1971, 2024, 262142])
        stamp = date_from_day(year_start(year) + i % 365), i * 137, rng.randrange(10**9)
        mem.write(STACK + 0x2f8, 8, ctx)
        mem.write(ctx + 8, 8, ctx + 32)
        mem.put_bytes(ctx + 32, struct.pack("<III", *stamp))
        m.regs[x.RDX] = OWNER
        guards = [s + 16 for s in slots] + [OWNER + 0x4078] + [r + 0x3c0 for r in rows]
        args = ["maintenance", *stamp, len(rows)]
        for j, at in enumerate(guards):
            tag = rng.randrange(3)
            if j < 3:
                mem.write(slots[j], 4, tag)
            elif j > 3:
                mem.write(rows[j - 4] + 0x378, 8, 1 << 63 if tag != 2 else 0)
            else:
                tag = 0
            period = rng.choice([1, 10, 1000, 2**32, MAX])
            last = rng.choice([0, 1, 10**10, MAX])
            args.extend((tag, period, last))
            mem.write(at, 8, period)
            mem.write(at + 8, 8, last)
        fragment(m, 0x2be1dd0, 0x2be1ffd)
        fragment(m, 0x2be5b68, 0x2be5ce5)
        fragment(m, 0x2be5fe5, 0x2be61c0)
        yield fields(args), fields(observed + [mem.read(at + 8, 8) for at in guards])


def oracle(image, patches=None):
    m = x.Machine(image, patches)
    mem = m.memory
    m.real = {0x15ed960, 0x162a9a0, 0x16290d0}
    for slot, addr in [(0x64e0f70, 0x15ed960), (0x64e0f78, 0x162a9a0),
                       (0x64e0aa0, 0x16290d0), (0x64e1890, 0x63efe40)]:
        check(image.relative()[slot] == addr, "oracle slot")
        mem.statics[slot] = addr

    def rounding(cpu):
        bits = cpu.xmm[0] & MAX
        value, = struct.unpack("<d", struct.pack("<Q", bits))
        check(not math.isfinite(value) or value <= 0 or value >= 2**64, "rounding hook range")
        # For the selected fallback inputs the value is already integral
        # or nonfinite. No finite in-range positive rounding is stubbed.
        check(not math.isfinite(value) or value.is_integer(), "fractional fallback")
        cpu.xmm_result = bits

    m.slots[0x63efe40] = rounding
    m.calls[0x44e0810] = lambda cpu: None
    rng = random.Random(1153910)
    today = date_from_day(year_start(2024))
    max_time = (0x7fffd6de, 86399, 999999999)
    delays = [0.0, -0.0, 1e-9, 0.125, 0.9999999999, 1., 1.25, 60., 86400., -1.,
              2.**63, 2.**65, math.inf, -math.inf, math.nan, 1e308]
    for i in range(2048):
        reset(m)
        tag = 1 if i % 13 else rng.choice([0, 2])
        delay, = struct.unpack("<Q", struct.pack("<d", delays[i % len(delays)]))
        owner = (today, 30, 500)
        gate = rng.choice([owner, owner, (today, 30, 501), (today, 29, 999999999),
                           (today + 16, 0, 0), (date_from_day(year_start(2024) - 1), 30, 0)])
        active = rng.choice([0, 6, MAX])
        current, base = rng.choice([(6, 0), (5, 0), (5001, 1), (5000, 1),
                                    (MAX, MAX), (MAX - 1, MAX), (10000, 0)])
        count = int(i % 7 != 0)
        last_time = (today, 59, rng.choice([0, 999999999, 1000000123]))
        arg = (today, rng.choice([58, 59, 60, 61, 119]), rng.choice([0, 1, 125000000, 999999999]))
        if i % 9 == 0:
            arg = last_time
        if i % 19 == 0:
            last_time, arg = max_time, max_time
        if i % 23 == 0:
            arg = max_time
        period, last = rng.choice([1, 1000, 2**32, MAX]), rng.choice([0, 0, 1, MAX])
        m.regs[x.RBX] = OWNER
        mem.write(STACK + 0x2e8, 8, STACK + 0x280)
        mem.write(OWNER + 0x3908, 4, tag)
        for off, word in [(0x3910, delay), (0x4228, active), (0x10, base), (0x28, current),
                          (0x7d0, count), (0x39b8, period), (0x39c0, last)]:
            mem.write(OWNER + off, 8, word)
        for addr, stamp in [(OWNER + 0x60, owner), (OWNER + 0x4294, gate),
                            (CH + 0x4fc, last_time), (STACK + 0x1c0, arg)]:
            mem.put_bytes(addr, struct.pack("<III", *stamp))
        stop = fragment(m, 0x2be635a, 0x2be6bc2, 0x2bea39f, 0x2be6ba2, 0x2be66b6)
        result = {0x2bea39f: "error", 0x2be66b6: "1"}.get(stop, "0")
        yield (fields(["oracle", tag, delay, *gate, active, base, period, last, *owner,
                       *arg, current, count, *last_time]), fields([result, mem.read(OWNER + 0x39c0, 8)]))
