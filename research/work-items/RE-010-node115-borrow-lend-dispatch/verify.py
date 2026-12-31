#!/usr/bin/env python3
"""RE-010. Interpret both #115 borrow/lend entry forms and shared checks."""
import argparse
from collections import Counter, namedtuple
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
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI, R8, R9

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SYSTEM, USER_ACTION = 0x2c0ba40, 0x2c07260
ROUTES = [(56, 0x2bda9e5, 0x2bda9f5, SYSTEM), (74, 0x2bdb0e2, 0x2bdb0f2, USER_ACTION)]
REAL = {0x2c74a70, 0x3c4a730, 0x5c456c0, 0x2c74e40, 0x3f18080, 0x420bdc0,
        0x35bf460, 0x4556410, 0x24cd450, 0x239e390, 0x2c3e8b0, 0x269b140,
        0x45584b0, 0x2761cd0, 0x451d1c0, 0x3bf4fa0}
SLOTS = {0x64e7b78: 0x3c4a730, 0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0,
         0x64e5130: 0x420bdc0, 0x64e6490: 0x451d1c0, 0x64e6498: 0x369a210,
         0x64e64a0: 0x3bf4fa0, 0x64e4ea8: 0x4524e40}
IMPORTS = {0x64df508: "memcpy", 0x64dfb50: "memcmp"}
TABLES = {
    0x60af30: [0x2c752de, 0x2c75145, 0x2c752de, 0x2c75145],
    0x5f2b30: [0x269b2fb, 0x269b15b, 0x269b226, 0x269b2f6],
    0x7d36f8: [0x451d1d8, 0x451d211, 0x451d1ea, 0x451d1f8],
}
EX = cpu.HEAP_BASE
PAY, USER, OUT, CLASS, USER_ROW, PAIR, TEXT, META, SPOT, COINS, RESERVE, VAULT, POSITION = (
    EX + i * 0x600 for i in range(12, 25)
)
KEY, ALIAS = bytes([1])*20, bytes([2])*20
MAX, EMPTY, LIMIT = (1 << 64)-1, 1 << 63, 0xccccccccccccccc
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

    for index, arm, site, sink in ROUTES:
        require(read(0x609f00 + index*4, 4) == struct.pack("<i", arm-0x609f00), "arm")
        require(image.fde(arm)[0] == image.fde(site)[0] == 0x2bda7c0, "router extent")
        call(site, sink)
    for table, targets in TABLES.items():
        require([table+x for x in struct.unpack("<4i", read(table, 16))] == targets, "switch")
    for site, target in [(0x2c07581, 0x2c74a70), (0x2c0bf52, 0x2c74e40),
                         (0x2c74ab7, 0x2c74e40), (0x2c7526e, 0x2c3e8b0),
                         (0x2c752c0, 0x2c3e8b0), (0x2c3eb8e, 0x2761cd0),
                         (0x2c3ec71, 0x2a892f0), (0x2761df3, 0x2bb68e0)]:
        call(site, target)
    require(all(image.relative()[k] == v for k, v in SLOTS.items()), "linked slots")
    dyn = {slot: i for slot, typ, add, i in image.relocations() if typ == 6 and add == 0}
    for slot, symbol in IMPORTS.items():
        name = struct.unpack("<I", read(image.named[".dynsym"]["address"] + dyn[slot]*24, 4))[0]
        require(read(image.named[".dynstr"]["address"]+name, len(symbol)+1) ==
                symbol.encode()+b"\0", symbol)
    records = []
    for start in sorted(REAL | {SYSTEM, USER_ACTION, 0x2bda7c0, 0x2bb68e0, 0x2a892f0,
                                0x2a88af0, 0x2a882a0, 0x3cd49f0, 0x43099f0, 0x421e9d0}):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(DECODER.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), "incomplete disassembly")
        records.append(dict(start=hex(start), end=hex(end), offset=image.offset(start), bytes=len(body),
                            sha256=digest(body), instructions=len(ops)))
    return dict(target_sha256=SHA, fdes=records, capstone=capstone.__version__,
                routes=[list(map(hex, r)) for r in ROUTES],
                tables={hex(k): list(map(hex, v)) for k, v in TABLES.items()},
                imports={hex(k): v for k, v in IMPORTS.items()},
                bindings={hex(k): hex(v) for k, v in SLOTS.items()})


Case = namedtuple("Case", "arm kind token has value category flags user_limit global_limit "
                  "prior_user prior_global seconds liquidity vault allow_account total hold "
                  "plan_tag reason delta check apply counter")
GOOD = Case(56, 1, 0, 1, 25, 0, 16, 3, 2, 0, 0, 1, 1, 0, 1, 100, 25, 0, 7, 75, 1, 17, 0)


def reference(m, tree, c):
    mem = m.memory
    mem.reset(0x10000)
    mem.put_bytes(EX, bytes(0xa000))
    m.real = REAL
    mem.statics.update(SLOTS)
    mem.statics.update({k: k for k in IMPORTS})
    mem.statics[0x64fd9a8] = 0
    read = mem.read
    trace = []
    observed = [0, 0, 0, 0, 0]
    coin = c.token

    def pack(addr, fmt, *values):
        mem.put_bytes(addr, struct.pack('<'+fmt, *values))

    def ret(v):
        return lambda machine: machine.regs.__setitem__(RAX, v)

    def address(p):
        require(mem.bytes_at(p, 20) == KEY, "original address")

    def alias(machine):
        mem.put_bytes(machine.regs[RDI], b'\1' + ALIAS)

    def admit(machine):
        r = machine.regs
        require(mem.bytes_at(r[RDX], 20) == ALIAS, "admission key")
        pack(r[RDI], 'H', 0x1a2)

    def parse(machine):
        r = machine.regs
        require(r[RSI] == TEXT and r[RDX] == len(text), "decimal input")
        pack(r[RDI], 'H2xIIII', 0x1a2, 0, 0, c.value & 0xffffffff, c.value >> 32)

    def scale(machine):
        r = machine.regs
        require(r[RDX] == 0 and (r[RCX] & 255) == 0, "exact units")
        pack(r[RDI], 'H6xQ', 0x1a2, c.value)

    def classify(machine):
        address(machine.regs[RSI])
        machine.regs[RAX] = CLASS

    def entry(machine):
        r = machine.regs
        address(r[RDX])
        require(r[RSI] == EX+0x6f8, "keyed limits")
        trace.append("u")
        pack(r[RDI], '4Q', int(c.prior_user != -1), USER_ROW, EX+0x6f8, 0)

    def insert(machine):
        r = machine.regs
        mem.put_bytes(USER_ROW+8, mem.bytes_at(r[RDX], 56))
        pack(r[RDI], "3Q", USER_ROW, 0, 0)

    def account(machine):
        address(machine.regs[RCX])
        trace.append("w")

    def move(machine):
        r = machine.regs
        address(r[RSI])
        require((r[RDI], r[RDX], r[RCX], r[R8]) == (EX, coin, 0, coin), "spot descriptor")
        trace.append("p" if r[R9] else "r")

    def lookup(machine):
        r = machine.regs
        require(r[RDI] == EX+0x3f0, "spot ledger")
        address(r[RSI])
        r[RAX] = SPOT

    def position(machine):
        address(machine.regs[RSI])
        machine.regs[RAX] = POSITION

    def calculate(machine):
        r = machine.regs
        require(r[RSI] == POSITION, "position")
        ptr = r[RDX]
        address(ptr+0x44)
        require(read(ptr+0x30, 8) == coin, "request token")
        require(read(ptr+0x10, 8) == c.kind, "operation")
        trace.append("q")
        observed[:] = [read(ptr, 8), read(ptr+8, 8) if read(ptr, 8) else 0,
                       read(ptr+0x18, 8) if c.kind in (1, 2) else 0, read(ptr+0x58, 1),
                       read(EX+0x58, 8)]
        dst = r[RDI]
        mem.put_bytes(dst, bytes(0x118))
        pack(dst, "QB", c.plan_tag, c.reason)
        pack(dst+0x108, "QB", c.delta, c.check)

    def apply(machine):
        r = machine.regs
        address(r[RSI])
        require((r[RDI], r[RDX], r[RCX] & 255, r[R9]) == (EX, coin, c.kind, 1), "apply")
        require(read(r[R8]+0x108, 8) == c.delta, "nonempty amount")
        trace.append("a")
        r[RAX] = c.apply

    def compare(machine):
        r = machine.regs
        a, b = [mem.bytes_at(r[reg], r[RDX]) for reg in (RDI, RSI)]
        r[RAX] = ((a > b) - (a < b)) & MAX

    def copy(machine):
        r = machine.regs
        mem.put_bytes(r[RDI], mem.bytes_at(r[RSI], r[RDX]))
        r[RAX] = r[RDI]

    m.calls = {
        0x2a8ab70: alias, 0x2c202b0: admit, 0x2c206b0: admit, 0x2a8a770: classify,
        0x3cd49f0: entry, 0x370ad30: insert, 0x4716cc0: lookup,
        0x2b6e540: ret(0), 0x26f7eb0: account, 0x26f6ff0: ret(PAIR),
        0x2a88af0: move, 0x2a882a0: move, 0x2bb68e0: calculate, 0x2a892f0: apply,
    }
    m.slots = {0x64dfb50: compare, 0x64df508: copy, 0x369a210: position,
               0x4524e40: ret(0), 0x43099f0: parse, 0x421e9d0: scale}
    mem.put_bytes(USER, KEY)
    text = str(c.value).encode().rjust(101 if c.has == 2 else 1, b'0')
    mem.put_bytes(TEXT, text)
    if c.arm == 56:
        pack(PAY, '3QB', c.has, c.value, coin, c.kind)
    else:
        pack(PAY, '4QB', len(text) if c.has else EMPTY, TEXT, len(text), coin, c.kind)
    pack(EX+0xb0, 'QQ', META, 2)
    pack(EX+0x58, 'QIII', c.counter, 0xf6401a, c.seconds, 0)
    pack(CLASS+0x3c, 'B', c.category)
    mem.put_bytes(EX+0x7b8, bytes((c.flags >> i) & 1 for i in range(6)))
    pack(EX+0x728, '8Q', 10000, c.allow_account, 10000, 0,
         5000, c.global_limit, 2000, c.user_limit)
    for base, count in [(EX+0x768, c.prior_global), (USER_ROW+0x28, max(0, c.prior_user)),
                        (PAIR, 0), (PAIR+24, 0)]:
        pack(base, 'QIII', count, 0xf6401a, 0, 0)
    exists = int(c.liquidity >= 0)
    has_vault = int(c.vault > 0)
    if tree:
        pack(EX+0x6c8, '4Q', EMPTY, RESERVE, 0, exists)
        pack(RESERVE+0x798, 'Q', coin)
        pack(RESERVE+0x7f2, 'H', exists)
        pack(RESERVE+0x48, 'Q', max(c.liquidity, 0))
        pack(EX+0xa18, '4Q', EMPTY, VAULT, 0, has_vault)
        mem.put_bytes(VAULT+0x7f0, KEY)
        pack(VAULT+0x8ce, 'H', has_vault)
        vault = VAULT+8
    else:
        pack(EX+0x6c8, '4Q', 1, RESERVE, 0, exists)
        pack(RESERVE, 'Q', coin)
        pack(RESERVE+0x50, 'Q', max(c.liquidity, 0))
        pack(EX+0xa18, '4Q', 1, VAULT, 0, has_vault)
        mem.put_bytes(VAULT, KEY)
        vault = VAULT+0x18
    pack(vault, 'I', int(c.vault == 3))
    pack(vault+0xb7, 'B', int(c.vault >= 2))
    pack(SPOT, '4Q', 1, COINS, 0, 1)
    pack(COINS, '4Q', coin, c.total, c.hold, 0)
    handler = SYSTEM if c.arm == 56 else USER_ACTION
    m.run(handler, {RDI: OUT, RSI: EX, RDX: USER, RCX: PAY})
    status = read(OUT, 1)
    require(status in (14, 15), "action result")
    error = 0 if status == 14 else read(OUT+16, 2)
    cause = read(OUT+18, 1) if error == 0xf1 else read(OUT+24, 8) if error == 0x154 else 0
    return (error, cause, read(USER_ROW+0x28, 8), read(EX+0x768, 8),
            read(USER_ROW+0x34, 4), read(EX+0x774, 4), read(EX+0xaa8, 8), read(EX+0x58, 8),
            *observed, "".join(trace) or "-")


def cases():
    for arm in (56, 74):
        change = GOOD._replace(arm=arm)._replace
        for kind in range(4):
            for flags in range(64):
                for liquidity in (0, 1):
                    yield change(flags=flags, kind=kind, liquidity=liquidity, has=flags & 1)
            for vault in range(4):
                for token in range(3):
                    yield change(kind=kind, vault=vault, token=token)
            for tag in range(4):
                for check in (0, 1):
                    for delta in (0, 75, 76, MAX):
                        yield change(plan_tag=tag, kind=kind, delta=delta, check=check, category=3)
        for category in range(5):
            for flags in range(16, 20):
                for allow in (0, 1):
                    yield change(flags=flags, category=category, allow_account=allow)
        for seconds in (0, 1, 2, 4, 5, 100):
            for user_count in (-1, 0, 2, 3, MAX):
                for global_count in (0, 1, 2, MAX):
                    yield change(seconds=seconds, prior_user=user_count, prior_global=global_count)
        for key, values in {
            "counter": [0, 1, MAX-1, MAX], "liquidity": [-1, 0, 1],
            "apply": [0, 1, 16, 17], "hold": [0, 25, 26, 100, 101, MAX],
            "value": [0, 1, LIMIT-1, LIMIT, MAX] if arm == 56 else [0, 1, 999],
        }.items():
            for value in values:
                yield change(**{key: value})
        rng = random.Random(arm)
        pick = rng.choice
        for _ in range(240):
            yield change(category=pick((0, 3, 4)), kind=rng.randrange(4),
                         flags=rng.randrange(64) | 16, token=rng.randrange(2), vault=pick((0,0,1,2,3)),
                         prior_user=pick((-1,0,3,MAX)), prior_global=pick((0,2,MAX)),
                         seconds=rng.randrange(8), liquidity=pick((-1,0,1,2)), total=pick((0,10,MAX)),
                         hold=pick((0,11,MAX)), delta=pick((0,1,MAX)), counter=pick((42,MAX)),
                         plan_tag=rng.randrange(4), apply=rng.randrange(18))
    yield GOOD._replace(arm=74, has=2)
    yield GOOD._replace(arm=74, has=2, token=2)
    yield GOOD._replace(arm=74, has=0, value=0)
    yield GOOD._replace(arm=56, value=MAX, token=2)
    yield GOOD._replace(arm=56, has=0, value=MAX)


def controls(image):
    DECODER.detail = True
    results = []
    change = GOOD._replace
    for pc, case in (
        (0x2c0bd79, change(value=LIMIT-1)), (0x2c0bd9a, change(value=0)),
        (0x2c0be8e, change(token=2)), (0x2c74ac1, change(arm=74, token=2)),
        (0x2c74b97, change(arm=74, has=2)), (0x3c4a845, change(arm=74, value=0)),
        (0x2c74ea1, change(category=4)), (0x2c750a9, change(user_limit=0)),
        (0x2c750ae, change(global_limit=0)), (0x2c750e6, change(liquidity=-1)),
        (0x2c75154, change(vault=2)), (0x2c7515e, change(vault=1)),
        (0x2c752e3, change(kind=2, vault=3)), (0x2c7529a, change(category=2)),
        (0x239e453, change(category=3, allow_account=0)), (0x451d1dd, change(kind=0, flags=0)),
        (0x451d1ea, change(kind=2, flags=0)), (0x451d1f8, change(kind=3, flags=0)),
        (0x451d21f, change(flags=0)), (0x451d24a, change(kind=0, flags=20)),
        (0x2761ed2, change(delta=76)), (0x2761e5f, change(delta=76)),
        (0x2c3ebaf, change(plan_tag=3)), (0x2c3ebe3, change(plan_tag=2)),
        (0x2c3ec76, GOOD), (0x2c3ec9c, change(delta=0)), (0x2c3ed15, change(apply=0)),
        (0x2c3ed8e, GOOD), (0x2c75391, GOOD),
    ):
        pos = image.offset(pc)
        ins = next(DECODER.disasm(image.blob[pos:pos+15], pc))
        offset = ins.imm_offset
        require(offset > 0, f"immediate at {pc:#x}")
        machine = cpu.Machine(image, patches={pc+offset: ins.bytes[offset] ^ 1})
        good = reference(cpu.Machine(image), False, case)
        changed = reference(machine, False, case)
        require(pc in machine.seen and good != changed, f"mutation undetected at {pc:#x}")
        results.append(dict(pc=hex(pc), operand=hex(pc+offset), original=ins.bytes.hex(),
                            fields=[i for i in range(len(good)) if good[i] != changed[i]]))
    return results


def main(write):
    image = cpu.load_image(expected=SHA)
    packet = audit(image)
    m = cpu.Machine(image)
    data = []
    for case in cases():
        try:
            ring = reference(m, False, case)
            tree = reference(m, True, case)
            require(ring == tree, f"layout disagreement {ring} {tree}")
        except Exception:
            print(case)
            raise
        data.append((*case, *ring))
    print(SHA, len(packet["fdes"]), "FDEs,", len(data)*2, "routes,", m.steps, "instructions")
    print("statuses", sorted(Counter(row[len(GOOD):len(GOOD)+2] for row in data).items())[:20])
    for record in packet["fdes"]:
        start, end = int(record["start"], 0), int(record["end"], 0)
        record["observed_instructions"] = sum(start <= v < end for v in m.seen)
        print(hex(start), record["observed_instructions"], "/", record["instructions"])
    packet["controls"] = controls(image)
    print(len(packet["controls"]), "operand mutations detected")
    rows = "".join("\t".join(map(str, row)) + "\n" for row in data)
    packet["vectors_sha256"] = digest(rows.encode())
    for file, content in [("cases.tsv", rows), ("records.json", json.dumps(packet, indent=2, sort_keys=True)+"\n")]:
        if write:
            (HERE / file).write_text(content)
        require((HERE / file).read_text() == content, file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)

