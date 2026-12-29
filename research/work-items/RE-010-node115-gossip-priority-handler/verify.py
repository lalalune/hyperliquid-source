#!/usr/bin/env python3
"""RE-010. Interpret the two #115 gossip bid paths on synthetic state."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DIRECT, TIMED = 0x285d2e0, 0x5344330
REAL = {0x2c32660, 0x5575080, 0x167ccb0, 0x3be5790, 0x63efe40, 0x14c2c50,
        0x1628f50, 0x162a290, 0x3bf4fa0, 0x28b5120, 0x537d0a0, 0x3bf4b00,
        0x3bfa910, 0x45584b0, 0x3fbb2a0}
ROUTES = [(0x2bda7c0, 0x609f00, 0x2bda963, 0x2bda973, 0x2c16020),
          (0x2bdbaa0, 0x60a360, 0x2bdbcb6, 0x2bdbcd9, DIRECT),
          (0x55f99b0, 0x927b08, 0x55f9bb2, 0x55f9bd5, TIMED)]
SLOTS = {0x64e1890: 0x63efe40, 0x64e6ac8: 0x3be5790, 0x64e64a0: 0x3bf4fa0,
         0x64dfff0: 0x1628f50, 0x64df4a0: 0x635de30, 0x64e5af8: 0x3bf4b00,
         0x64e5050: 0x421b2e0, 0x64e6ad0: 0x3fbb2a0, 0x64dffe8: 0x14c2c50,
         0x64e0fc0: 0x162a290, 0x64df480: 0x6355830, 0x64e4ea8: 0x4524e40,
         0x64df6a0: 0x1680c30}
EX = cpu.HEAP_BASE
PAY, USER, OUT, SLOTS_BASE, TEXT, SPOT, COINS, META, BUCKET, FEES, USERS, NAME = (
    EX + i * 0x500 for i in range(16, 28)
)
KEY = bytes(range(20))
MAX = (1 << 64) - 1
LIMIT = 0xccccccccccccccc
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def audit(image):
    def read(va, size):
        pos = image.offset(va)
        return image.blob[pos:pos+size]

    def call(site, target):
        require(read(site, 5) == b"\xe8" + struct.pack("<i", target - site - 5), hex(site))

    for base, table, arm, site, sink in ROUTES:
        require(read(table + 80*4, 4) == struct.pack("<i", arm-table), "arm 80 entry")
        require(image.fde(arm)[0] == image.fde(site)[0] == base, "router extent")
        call(site, sink)
    call(0x2c16327, DIRECT)
    require(read(0x7bf998+20*4, 4) == struct.pack("<i", 0x3fbb38e-0x7bf998), "event")
    require(all(image.relative()[k] == v for k,v in SLOTS.items()), "linked slots")
    records = []
    for start in sorted(REAL | {DIRECT, TIMED, 0x2c16020, 0x1567a50} | {r[0] for r in ROUTES}):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(DECODER.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), "incomplete disassembly")
        records.append(dict(start=hex(start), end=hex(end), offset=image.offset(start), bytes=len(body),
                            sha256=digest(body), instructions=len(ops)))
    return dict(target_sha256=SHA, fdes=records, capstone=capstone.__version__,
                routes=[list(map(hex, r)) for r in ROUTES],
                bindings={hex(k): hex(v) for k, v in SLOTS.items()})


class CalendarFault(Exception):
    pass


def reference(m, handler, case):
    (ip, index, cap, maximum, size, completed, period, bucket, initial, floor,
     token, now, nanos, total, hold, fees) = case
    mem = m.memory
    mem.reset(0x10000)
    mem.put_bytes(EX, bytes(0x9000))
    m.real = REAL
    mem.statics.update(SLOTS)
    mem.statics[0x64fd9a8] = 0
    read = mem.read
    released = []
    entries = []

    def pack(addr, fmt, *values):
        mem.put_bytes(addr, struct.pack('<'+fmt, *values))

    def lookup(machine):
        r = machine.regs
        require(r[RDI] == EX+0x3f0 and mem.bytes_at(r[RSI], 20) == KEY, "balance key")
        r[RAX] = SPOT

    def ret(v):
        return lambda machine: machine.regs.__setitem__(RAX, v)

    def balance(machine):
        r = machine.regs
        require(r[RSI] == SPOT and r[RDX] == token, "balance entry")
        entries.append("coin")

    def fee(machine):
        r = machine.regs
        require(r[RSI] == EX+0x5b0 and r[RDX] == token, "fees entry")
        entries.append("fees")

    def name(machine):
        r = machine.regs
        require(r[RSI] == token and r[RDX] == EX+0x90, "token name")
        pack(r[RDI], 'QQQ', 3, NAME, 3)

    def release(machine):
        r = machine.regs
        released.append((r[RDI],r[RSI]))

    def invalid_date(machine):
        pack(machine.regs[RDI], "QQ", 1, NAME)

    def panic(machine):
        require(machine.regs[RDI] == 0x4649ca, "panic source")
        raise CalendarFault

    def drop(machine):
        pass

    m.calls = {
        0x2c94f00: drop, 0x5630000: drop, 0x42320d0: drop, 0x3d08df0: drop,
        0x4716cc0: lookup, 0x4717440: ret(0), 0x3ee69c0: ret(BUCKET),
        0x4717fb0: ret(SPOT), 0x3ccabb0: balance, 0x3f16820: ret(COINS+8),
        0x2dbaf90: fee, 0x24247b0: ret(FEES), 0x4dc0cd0: fee, 0x4da6840: ret(FEES),
        0x1567a50: invalid_date,
    }
    m.slots = {0x6355830: ret(USERS), 0x635de30: release, 0x421b2e0: name,
               0x4524e40: drop, 0x1680c30: panic}
    mem.put_bytes(USER, KEY)
    mem.put_bytes(TEXT, ip)
    pack(PAY, '6Q', cap, maximum, len(ip), TEXT, len(ip), index)
    pack(EX+0x38e0, 'QQQ', 1 << 63 if size < 0 else size, SLOTS_BASE, max(0, size))
    row = SLOTS_BASE + (index if index < size else 0)*0x50
    pack(row, '9Q', completed, 29, period, bucket, MAX, initial, token, floor, 0)
    pack(EX+0x3f0, 'QQQ', 1, SPOT, 1)
    pack(SPOT, 'QQQQ', 1, COINS, 0, 1)
    pack(COINS, 'QQQQ', token, total, hold, 171)
    pack(FEES, 'Q', fees)
    pack(EX+0xb0, 'QQ', META, 2)
    pack(META+0x49, 'B', 6)
    pack(META+0x158+0x49, 'B', 3)
    day, seconds = divmod(now, 86400)
    date = m.run(0x1628f50, {RDI: 719163+day}) & 0xffffffff
    require(date != 0, "now out of range")
    pack(EX+0x60, 'III', date, seconds, nanos)
    extra = 0
    try:
        require(m.run(handler, {RDI: OUT, RSI: PAY, RDX: USER, RCX: EX}) == OUT, "sret")
        result = read(OUT, 1)
        require(result in (14, 15), "action tag")
        status = 0 if result == 14 else read(OUT+16, 2)
        if status == 0x154:
            extra = read(OUT+24, 8)
        elif status == 0x158:
            require(read(OUT+24, 8) == PAY+16, "length reference")
        elif status in (0x18e, 0x18f):
            if read(OUT+32, 8) == token and read(OUT+40, 1) == 0:
                extra = read(OUT+24, 8)
            else:
                require(status == 0x18f and token >= 2, "gas payload")
                status = -2
    except CalendarFault:
        status = -1
    if status == 0:
        require(released == [(NAME,3), (USERS,20)], "drop recipients")
        require(mem.bytes_at(USERS,20) == KEY, "recipient")
        require(entries in (["coin","fees"], ["coin","coin","fees"]), "entry sequence")
    else:
        require(not released and not entries, "effect on error")
    require(read(COINS+24, 8) == 171, "entry notional")
    return (status, extra, read(row, 8), read(row+8, 8), read(row+64, 1), read(row+65, 4),
            read(COINS+8, 8), read(COINS+16, 8), read(FEES, 8))


GOOD = (b'192.0.2.3', 1, 1, 1000, 2, 0, 1000, 1, 1000, 100, 1, 1, 500000000, 800, 200, 5)

def change(**kwargs):
    fields = "ip index cap maximum size completed period bucket initial floor token now nanos total hold fees".split()
    row = list(GOOD)
    for field, value in kwargs.items():
        row[fields.index(field)] = value
    return tuple(row)


def cases():
    yield GOOD
    for ip in (b'', b"256.0.0.1", b"192.168.1", b"12..1.1", b"1.02.3.4", b"1.2.3.4.",
               b"1.2.3.4\0", b"127.0.0.1 ", b" 0.0.0.0", b"+1.2.3.4", b"1.2.3.4:1",
               b"::1", b"\xff.2.3.4", b"255.255.255.255", b"0.0.0.0", b"000.000.000.000",
               b"255.255.255.255x"):
        yield change(ip=ip)
    for i in range(256):
        yield change(ip=b"198.51.100."+str(i).encode())
        yield change(ip=b"1.2."+bytes([i])+b".4")
    for field, vals in dict(index=(0, 2, LIMIT-1, LIMIT, MAX), maximum=(0,549,550,LIMIT-1,LIMIT,MAX),
                            cap=(0,2,3,MAX), size=(-1,0,1), completed=(1,),
                            now=(-1,0,2,3,86400,86400*365*100),
                            nanos=(0,1,499999,500000,500001,999499999,999500000,999999999),
                            token=(0,2,MAX), total=(0,749,750,751,MAX),
                            hold=(250,251,MAX), fees=(0,MAX-550,MAX-549,MAX),
                            bucket=(0,2,MAX), period=(0,1,999,1001,2000,MAX)).items():
        for v in vals:
            yield change(**{field:v})
    yield change(index=MAX, maximum=MAX, ip=bytes(16))
    yield change(cap=3, maximum=MAX, ip=bytes(16))
    yield change(cap=2, maximum=MAX)
    yield change(completed=1, period=MAX)
    yield change(initial=99)
    yield change(initial=99, now=0)
    yield change(initial=0, floor=0, total=0, hold=0)
    yield change(initial=0, floor=0, total=0, hold=1)
    yield change(initial=0, floor=0, total=0, hold=0, token=2)
    yield change(period=0, now=0, nanos=0)
    yield change(period=MAX, bucket=0, now=0, nanos=0, initial=MAX, floor=1, cap=0)
    rng = random.Random(DIRECT)
    choose = rng.choice
    for i in range(768):
        period = choose((0, 1, 3, 999, 1000, 1001, 123456, 86400000, 987654321, 1000000000000))
        bucket = choose((0, 1, 2, 3, 171, 4096))
        start = period * bucket
        ms = start + choose((0, 1, 2, period // 2, max(period-1,0), period, period+1))
        secs, rem = divmod(ms, 1000)
        sub = choose((0, 1, 499999, 500000, 500001, 999999))
        floor = choose((0, 1, 2, 249, 100000, 1 << 63, MAX))
        initial = choose((floor, min(floor+1,MAX), 500, 1000000, (1 << 53)+1, MAX-1, MAX))
        yield change(period=period, bucket=bucket, now=secs, nanos=rem*1000000+sub,
                     initial=initial, floor=floor, token=i & 1, total=MAX, hold=0, fees=i,
                     cap=int(i % 5 == 0), maximum=choose((0,1,250,1000,LIMIT-1)))



def controls(image):
    # Mutate decoded operands in the interpreter's private instruction stream.
    DECODER.detail = True
    results = []
    for handler, delta, outer, debit in (
        (DIRECT, 0, 0, 0), (TIMED, TIMED-DIRECT, 0x5575080-0x2c32660, 0x537d0a0-0x28b5120)
    ):
        checks = [
            (0x285d32f+delta, change(maximum=LIMIT)),
            (0x285d335+delta, change(maximum=MAX)),
            (0x285d33f+delta, change(index=MAX)),
            (0x285d36d+delta, change(ip=b'!'*16)),
            (0x285d3dd+delta, change(ip=b'1.2.3.4x')),
            (0x167cd97, GOOD),
            (0x3be57a1, change(completed=1)),
            (0x3be57f0, change(period=1101, nanos=100000000)),
            (0x3be57fd, change(now=0)),
            (0x3be589d, change(initial=99)),
            (0x2c3274b+outer, change(maximum=549)),
            (0x2c32778+outer, change(size=-1)),
            (0x2c32782+outer, change(size=0)),
            (0x2c32907+outer, change(total=749)),
            (0x28b519b+debit, GOOD),
            (0x28b5314+debit, GOOD),
            (0x28b5359+debit, change(fees=MAX)),
        ]
        for pc, case in checks:
            offset = image.offset(pc)
            ins = next(DECODER.disasm(image.blob[offset:offset+15], pc))
            pos = ins.imm_offset
            require(pos > 0, f"immediate at {pc:#x}")
            machine = cpu.Machine(image, patches={pc+pos: ins.bytes[pos] ^ 1})
            good = reference(cpu.Machine(image), handler, case)
            changed = reference(machine, handler, case)
            require(pc in machine.seen and good != changed, f"mutation undetected at {pc:#x}")
            results.append(dict(handler=hex(handler), pc=hex(pc), operand=hex(pc+pos),
                                original=ins.bytes.hex(), output_fields=[
                                    i for i in range(len(good)) if good[i] != changed[i]]))
    return results


def main(write):
    image = cpu.load_image(expected=SHA)
    packet = audit(image)
    m = cpu.Machine(image)
    data = []
    for case in cases():
        try:
            direct = reference(m, DIRECT, case)
            timed = reference(m, TIMED, case)
            require(direct == timed, f"handler mismatch {direct} {timed}")
        except Exception:
            print(case)
            raise
        data.append((case[0].hex(), *case[1:], *direct))
    print(SHA, len(packet["fdes"]), "FDEs,", len(data)*2, "routes,", m.steps, "instructions")
    print("statuses", sorted(Counter(row[16] for row in data).items()))
    for record in packet["fdes"]:
        start, end = int(record["start"], 0), int(record["end"], 0)
        record["observed_instructions"] = sum(start <= v < end for v in m.seen)
        print(hex(start), record["observed_instructions"], "/", record["instructions"])
    packet["controls"] = controls(image)
    print(len(packet["controls"]), "operand mutations detected")
    rows = "".join("\t".join(map(str, row)) + "\n" for row in data)
    packet["vectors_sha256"] = digest(rows.encode())
    for file, content in [("cases.tsv", rows), ("records.json", json.dumps(packet, indent=2)+"\n")]:
        if write:
            (HERE / file).write_text(content, encoding="utf-8")
        require((HERE / file).read_text(encoding="utf-8") == content, file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
