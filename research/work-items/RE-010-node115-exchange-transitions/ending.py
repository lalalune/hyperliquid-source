"""Static interpretation of #115 0x2c71250 with explicit call contracts."""
import random
import struct

import bole_rate115 as x
from periodic import check, MAX

BASE = x.HEAP_BASE
OWNER = BASE + 0x1000
SENDS = BASE + 0x6000
QUEUE = BASE + 0x7000
INCREMENTS = BASE + 0x8000
OUTPUT = BASE + 0x9000
HELD = BASE + 0xa000
TOTALS = BASE + 0xb000
ROWS = BASE + 0xc000
COPY = 0x7f000010
MASK = 2**256 - 1


def sample_cases(n):
    rng = random.Random(115012)
    def edge():
        return rng.choice([0, 1, MAX, MAX - 1, rng.getrandbits(64)])
    def addr():
        return bytes([rng.randrange(1, 4)]) * 20
    for i in range(n):
        high = rng.choice([0, MASK, 1 << 64, 1 << 192, rng.getrandbits(256)])
        candidate = (high + rng.choice([-1, 0, 1, rng.getrandbits(256)])) & MASK
        special = rng.choice([0, 1, MAX, rng.getrandbits(64)])
        flags = [i % 4, int(i % 7 == 0), int(i % 5 == 0), (i // 4) % 2, special,
                 int(i % 3 == 0), edge(), edge()]
        sends = [(rng.randbytes(32), rng.choice([special, 0, 0, edge()]), edge(), addr())
                 for _ in range(i % 8)]
        queued = [(rng.choice([0x99, 0xe2, 0xbf, 0x86]), rng.randbytes(232), addr(), rng.randbytes(32))
                  for _ in range(i % 6)]
        inc = [(addr(), edge()) for _ in range(i % 9)]
        yield flags, high, candidate, sends, queued, inc


def evaluate(m, sample):
    flags, high, candidate, sends, queued, inc = sample
    tag, latched, wrap, special_set, special, seq_set, seq, count = flags
    mem = m.memory
    mem.reset()
    mem.put_bytes(OWNER, bytes(0x5000))
    for at, size, val in ((0, 4, seq_set), (8, 8, seq), (0x50, 8, count), (0x80, 4, special_set),
                          (0x88, 8, special), (0x37b8, 32, high), (0x37da, 1, latched), (0x37db, 1, wrap)):
        mem.write(OWNER + at, size, val)
    args = [*flags, high.to_bytes(32, 'little').hex(), candidate.to_bytes(32, 'little').hex(), len(sends)]
    for i, (ctx, token, amount, recipient) in enumerate(sends):
        mem.put_bytes(SENDS + i * 72, struct.pack('<32sQQ20s4x', ctx, token, amount, recipient))
        args.extend([ctx.hex(), token, amount, recipient.hex()])
    args.append(len(queued))
    for i, (action, payload, sender, ctx) in enumerate(queued):
        mem.put_bytes(QUEUE + i * 296, struct.pack('<Q232s20s32s4x', action, payload, sender, ctx))
        args.extend([action, payload.hex(), sender.hex(), ctx.hex()])
    args.append(len(inc))
    for i, (key, amount) in enumerate(inc):
        mem.put_bytes(INCREMENTS + ((i + 8) % 10) * 32, struct.pack('<20s4xQ', key, amount))
        args.extend([key.hex(), amount])

    sums, logs, calls, keys = [], [], [], {}
    maps = {HELD: {}, TOTALS: {}}

    def produce(cpu):
        out = cpu.regs[x.RDI]
        check(cpu.regs[x.RSI] == OWNER + 0x1108, "producer owner")
        mem.put_bytes(out, struct.pack('<10Q', len(sends), SENDS, len(sends),
                                      len(queued), QUEUE, len(queued), 10, INCREMENTS, 8, len(inc)))

    def check_sum(cpu):
        check(cpu.regs[x.RSI] == OWNER, "check owner")
        sums.append(cpu.regs[x.RDX])
        out = cpu.regs[x.RDI]
        mem.write(out, 8, tag)
        mem.write(out + 8, 32, candidate)

    def log(cpu):
        logs.append((cpu.regs[x.RDI], cpu.regs[x.RSI]))
        check(logs[-1] in ((3, 0x644d9a8), (0, 0x644d648), (0, 0x6487460)), "unhandled log")

    def lookup(cpu):
        base = {OWNER + 0x3780: HELD, OWNER + 0x3ff8: TOTALS}[cpu.regs[x.RSI]]
        key = mem.bytes_at(cpu.regs[x.RDX], 20)
        if key not in maps[base]:
            slot = base + len(maps[base]) * 8
            maps[base][key] = slot
            mem.write(slot, 8, 0)
        keys[cpu.regs[x.RDI]] = maps[base][key]

    def finish(cpu):
        cpu.regs[x.RAX] = keys.pop(cpu.regs[x.RDI])

    def copy(cpu):
        dst, src, size = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        check(size in (0xf0, 0xe8, 0x130), "copy size")
        mem.copy(dst, src, size)
        cpu.regs[x.RAX] = dst

    def allocate(cpu):
        check(cpu.regs[x.RDI] <= 0x130 * (len(sends) + len(queued)), "allocation")
        cpu.regs[x.RAX] = ROWS

    def action(cpu, wrapped):
        check(cpu.regs[x.RSI] == OWNER, "action owner")
        sender = mem.bytes_at(cpu.regs[x.RDX], 20)
        payload = cpu.regs[x.RCX]
        action_tag = mem.read(payload, 8)
        if wrapped:
            ptr = mem.read(cpu.regs[x.RSP] + 16, 8)
            check(mem.read(ptr, 1) == 0, "wrapped context tag")
            context = mem.bytes_at(ptr + 1, 32).hex()
        else:
            context = "-"
        # Include only live bytes for the constructed SystemSpotSend payload.
        data = mem.bytes_at(payload + 8, 36 if action_tag == 0xbf else 232)
        calls.append([sender.hex(), action_tag, data.hex(), context,
                      mem.read(OWNER + 0x50, 8), mem.read(OWNER + 0x78, 1),
                      mem.read(OWNER + 8, 8) if mem.read(OWNER, 4) == 1 else "-"])
        out = cpu.regs[x.RDI]
        mem.write(out, 1, 1 if len(calls) % 2 else 15)
        mem.write(out + 16, 112, len(calls))

    def convert_tag15(cpu):
        check(mem.read(cpu.regs[x.RSI], 112) == len(calls), "tag 15 payload")
        mem.write(cpu.regs[x.RDI], 24, len(calls))

    def convert(cpu):
        check(mem.read(cpu.regs[x.RSI], 1) == 1, "unexpected reply")
        mem.write(cpu.regs[x.RDI], 40, len(calls))

    def ignore(cpu):
        pass

    m.real = {0x2317810, 0x2c70fe0}
    m.calls = {0x29a6b90: produce, 0x2c70160: check_sum, 0x2db1410: lookup, 0x24239e0: finish,
               0x2db5da0: lookup, 0x2424400: finish, 0x2bda7c0: lambda cpu: action(cpu, False),
               0x2c69220: lambda cpu: action(cpu, True), 0x421dc00: ignore, 0x2825090: ignore,
               0x25f77a0: convert_tag15, 0x2df6730: ignore}
    m.slots = {COPY: copy, 0x6355830: allocate, 0x635de30: ignore, 0x4524e40: log, 0x36aec00: convert}
    m.run(0x2c71250, {x.RDI: OUTPUT, x.RSI: OWNER, x.RDX: 0})
    check(len(sums) == 1 and mem.read(OUTPUT + 16, 8) == len(calls), "receipt count")
    result = [sums[0], logs.count((0, 0x644d648)), logs.count((3, 0x644d9a8)),
              mem.read(OWNER + 0x37da, 1), mem.bytes_at(OWNER + 0x37b8, 32).hex(),
              mem.read(OWNER + 0x50, 8), mem.read(OWNER + 0x78, 1),
              mem.read(OWNER + 8, 8) if mem.read(OWNER, 4) == 1 else "-"]
    for table in maps.values():
        result.append(len(table))
        for key, slot in sorted(table.items()):
            result.extend([key.hex(), mem.read(slot, 8)])
    for i, call in enumerate(calls):
        row = mem.read(OUTPUT + 8, 8) + i * 0x130
        check(mem.bytes_at(row + 0x118, 20).hex() == call[0] and mem.read(row, 8) == call[1]
              and (mem.read(row + 0xf0, 40) == i + 1 if i % 2 == 0 else
                   mem.read(row + 0xf0, 1) == 15 and mem.read(row + 0xf8, 24) == i + 1),
              "receipt layout")
        result.extend(call)
    return "end " + " ".join(map(str, args)), " ".join(map(str, result))


def ending(image, patches=None):
    m = x.Machine(image, patches)
    m.memory.statics.update({slot: image.relative()[slot] for slot in
                             (0x64df480, 0x64df4a0, 0x64e4ea8, 0x64e6420)})
    m.memory.statics.update({0x64df508: COPY, 0x64f01d8: 0})
    for sample in sample_cases(512):
        yield evaluate(m, sample)
