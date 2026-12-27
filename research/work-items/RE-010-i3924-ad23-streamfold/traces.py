"""Static instruction traces for #115 recording stream rows. No ELF execution.

Based on the synthetic table and iterator layout in RE-010-node115-router-callers.
The captured instructions are data for the repository's Python decoder.
"""
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI, R8

START = 0x5866CB0
EX = cpu.HEAP_BASE
IT, SRC, DEST, CTRL, BUCKETS = (EX + n * 0x1000 for n in range(4, 9))
USER = bytes(range(1, 21))
MAX = 2**64 - 1
EPOCH = 0xF6401A
MAP = EX + 0x14D8
FOLLOW = {0x4EF4560, 0x4ECEAD0, 0x4EFF000, 0x582C250, 0x4EF54C0}
CALLBACKS = {0x64E4F20: 0x36C5A80, 0x64E6420: 0x36AEC00, 0x64EBC68: 0x51FCD30}


def check(value, reason):
    if not value:
        raise ValueError(reason)


def trace(machine, case):
    (n, prefix, date, seconds, nanos, deadline, tag, flag, reply, seq, dispatches,
     active, initial, weight, replace_count) = case
    mem = machine.memory
    mem.reset(0xA000)
    write, read, get = mem.put_bytes, mem.read, mem.bytes_at
    write(EX, bytes(0xA000))
    mem.statics.update(CALLBACKS)
    mem.statics[0x64DF508] = 0x64DF508
    machine.real = FOLLOW
    events = []

    def put(p, fmt, *values):
        write(p, struct.pack("<" + fmt, *values))

    put(EX, "QQ", int(seq is not None), seq or 0)
    put(EX + 0x50, "Q", dispatches)
    put(EX + 0x60, "iII", date, seconds, nanos)
    put(EX + 0x78, "B", active)
    put(IT, "4Q", SRC, SRC, n, SRC + n * 0x148)
    put(IT + 64, "4Q", IT + 96, prefix, DEST, EX)
    write(DEST, b"\xa5" * ((n + prefix) * 0x168))
    for i in range(n):
        p = SRC + i * 0x148
        put(p, "QQQ", int(deadline is not None), deadline or 0, 0x86)
        put(p + 0x38, "Q", i + 1)
        put(p + 0x100, "QQ", i, MAX - i)
        write(p + 0x110, USER + bytes([flag, tag]) + bytes([i + 1]) * 32)
    exists = int(initial is not None)
    put(MAP, "9Q", 4, BUCKETS, exists, CTRL, 15, 14 - exists, exists, 0, 0)
    write(CTRL, b"\xff" * 32)
    if exists:
        write(BUCKETS + 0x48, USER)
        put(BUCKETS + 16, "Q", initial)
        machine.run(0x4EF4560, {RDI: 0, RSI: 0, RDX: BUCKETS + 0x48})
        h = machine.regs[RAX]
        for k in (h % 16, h % 16 + 16):
            put(CTRL + k, "B", h >> 57)
        put(CTRL - 8 * (h % 16) - 8, "Q", 0)

    def action(address):
        current = read(IT + 8, 8) - 0x148
        check(SRC <= current < SRC + n * 0x148 and get(address, 240) == get(current + 16, 240),
              "action move or iterator advance")
        return current

    def copy(m):
        r = m.regs
        mem.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def weigh(m):
        action(m.regs[RDI])
        m.regs[RAX] = weight
        events.append("weight")

    def route(m):
        r = m.regs
        action(r[RCX])
        check(r[RSI] == EX and get(r[RDX], 20) == USER, "router arguments")
        events.append(f"router.{read(EX + 0x50, 8)}.{read(EX + 0x78, 1)}")
        if replace_count:
            put(EX + 0x50, "Q", 17)
        put(r[RDI], "B", reply)
        if reply == 15:
            put(r[RDI] + 16, "H", 0xD0)

    def record(m):
        r = m.regs
        current = action(r[R8])
        check(r[RDI] == EX + 0x7C0 and get(r[RSI], 20) == USER, "record base or user")
        check(get(r[RCX], 32) == get(current + 0x126, 32), "record payload")
        check(read(EX + 0x78, 1) == 0, "active byte still set at record")
        events.append(f"record.{r[RDX]}.{read(r[RCX], 1)}")

    def success(m):
        r = m.regs
        check(read(r[RSI], 1) == 14, "success operand")
        events.append(f"ok.{r[RDX] & 255}")
        write(r[RDI], b"\x0e" * 40)

    def failure(m):
        r = m.regs
        check(read(r[RSI], 2) == 0xD0, "error operand")
        events.append(f"error.{r[RDX] & 255}")
        write(r[RDI], b"\x5a" * 24)

    def drop_error(m):
        check(read(m.regs[RDI], 2) == 0xD0, "dropped error")

    def finish(m):
        check(m.regs[RDI] == IT and read(IT + 8, 8) == SRC + n * 0x148, "unfinished input")
        check(read(IT + 96, 8) == n + prefix, "length writeback order")

    machine.calls = {0x54A2F90: route, 0x4E4C690: failure, 0x5951270: drop_error, 0x59D02B0: finish}
    machine.slots = {0x64DF508: copy, 0x36C5A80: weigh, 0x36AEC00: success, 0x51FCD30: record}
    machine.run(START, {RDI: IT, RSI: IT + 64})
    check(read(IT + 96, 8) == prefix + n and get(DEST, prefix * 360) == b"\xa5" * (prefix * 360),
          "output prefix or count")
    for i in range(n):
        src = SRC + i * 0x148
        out = DEST + (prefix + i) * 0x168
        check(get(out, 240) == get(src + 16, 240) and get(out + 0x118, 20) == USER, "output fields")
        check(get(out + 0x130, 49) == get(src + 0x100, 16) + get(src + 0x125, 33), "metadata or context")
        if read(out + 240, 1) == 15:
            check(get(out + 248, 24) == b"\x5a" * 24, "error output")
        else:
            check(get(out + 240, 40) == b"\x0e" * 40, "success output")
    size = read(MAP + 16, 8)
    check(size in (0, 1), "duplicate key")
    if size:
        check(get(BUCKETS + 0x48, 20) == USER, "wrong usage key")
    return (read(EX + 8, 8) if read(EX, 4) == 1 else None, read(EX + 0x50, 8), read(EX + 0x78, 1),
            read(BUCKETS + 16, 8) if size else None, int(get(BUCKETS + 0x38, 12) == get(EX + 0x60, 12)),
            ",".join(events) or "-")


def cases():
    for tag in (0, 1, 2):
        for flag in (0, 1, 255):
            for reply in (14, 15):
                for deadline in (None, 7999, 8000, 8001):
                    yield (2, 1, EPOCH, 8, 999999, deadline, tag, flag, reply,
                           MAX - 1, MAX - 1, 1, 55, 3, 0)
    for tag in (0, 1, 2, 255):
        for n in (0, 1, 3):
            yield (n, 2, EPOCH, 8, 0, None, tag, 17, 14, None, 0, 0, None, 3, 1)
    for weight in (0, 3, 2**62 - 1, 2**62, MAX):
        for initial in (None, 0, MAX - 4):
            yield (2, 0, EPOCH, 8, 0, 1, 0, 12, 14, None, 1, 0, initial, weight, 0)
    for date, sec, ns, edge in (((1969 << 13) | 0x19, 8, 0, 0), (0x1C, 9, 1, 0),
                                (EPOCH, 8, 1000000, 8001), ((2000 << 13) | 967, 0, 0, 951782400000)):
        for expiry in sorted({max(edge - 1, 0), edge, edge + 1}):
            yield (1, 0, date, sec, ns, expiry, 0, 0, 14, None, 0, 0, None, 1, 0)


def generate(blob):
    check(hashlib.sha256(blob).hexdigest() == cpu.SHA256, "node #115 digest")
    image = cpu.Image(blob)
    check(all(image.relative()[pos] == dst for pos, dst in CALLBACKS.items()), "dynamic callback")
    machine = cpu.Machine(image)
    rows = []
    for case in cases():
        result = trace(machine, case)
        rows.append("\t".join("-" if x is None else str(x) for x in case + result))
    seen = sorted({image.fde(pc)[0] for pc in machine.seen})
    check(set(seen) == FOLLOW | {START}, "unexpected instruction owner")
    return "\n".join(rows) + "\n", dict(rows=len(rows), steps=machine.steps, sites=len(machine.seen),
        fold_sites=sum(START <= pc < START + 1574 for pc in machine.seen), fdes=seen)
