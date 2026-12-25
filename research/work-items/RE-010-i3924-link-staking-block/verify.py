#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3924. Interpret node #115 linkStakingUser on small exchange maps."""
import argparse
import json
import runpy
from collections import Counter
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Entry, nested entry, request prerequisite, start of stake and relationship maps.
COPIES = [
    (0x2C1D070, 0x2CF8E00, 0x2C78640, 0xFB0, 0x40A0),
    (0x54F56C0, 0x58C07D0, 0x5611BD0, 0xFB0, 0x40A0),
    (0x552BFD0, 0x58C06E0, 0x5611A20, 0x1B20, 0x4C10),
]
REQUEST, FINAL, UPDATE = 0x469FA60, 0x469FE90, 0x3CE1080
H = x.HEAP_BASE
STATE, LINKS, STAKE, CALLER, ACTION, OUT, MSG = (H + i for i in (0, 0x10000, 0x11000, 0x12000, 0x13000, 0x14000, 0x15000))
CAP = 16


def need(condition, label):
    if not condition:
        raise ValueError(label)


def key(n):
    return bytes(range(1, 20)) + bytes([n])


def compare(m):
    a, b, n = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
    need(n == 20, "key size")
    left, right = (m.memory.bytes_at(k, n) for k in (a, b))
    m.regs[x.RAX] = ((left > right) - (left < right)) & 0xFFFFFFFF


def move(m):
    a, b, n = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
    need(n % 41 == 0 and min(a, b) >= LINKS and max(a, b) + n <= LINKS + 41 * CAP, "row move")
    m.memory.copy(a, b, n)
    m.regs[x.RAX] = a


def allocate(m):
    need(m.regs[x.RDI] in (31, 36, 43, 45), "diagnostic size")
    m.regs[x.RAX] = MSG


class Trace(x.Machine):
    def step(self, row):
        if row.va == UPDATE:
            need(self.regs[x.RSI] == self.table, "upsert table")
            user = self.memory.bytes_at(self.regs[x.RDX], 20)
            value = self.memory.bytes_at(self.regs[x.RCX], 21)
            need(user == key(user[-1]) and value[1:] == key(value[-1]), "upsert key")
            self.writes.append((user[-1], value[0], value[-1]))
        return super().step(row)


def run(image, copy, outer, case, head=0, patch=None):
    entry, nested, prerequisite, stake, links = copy
    caller, peer, finalize, staked, before = case
    m = Trace(image, patch)
    m.writes = []
    m.table = STATE + links
    mem = m.memory
    m.real = {0x2A8AB70, 0x24CD450, 0x57F8FF0, 0x2C202B0, 0x2C206B0, 0x5551140, 0x5551540,
              0x5551920, 0x2443A40, 0x51E4C80, prerequisite, 0x4556850, 0x4559130, UPDATE,
              0x4546140, 0x4572F70, REQUEST, FINAL}
    mem.statics.update({0x64E7A80: FINAL, 0x64E7F20: REQUEST})
    for slot, hook in [(0x64DFB50, compare), (0x64DF568, move), (0x64DF480, allocate)]:
        mem.statics[slot] = x.MARK_BASE + slot
        m.slots[x.MARK_BASE + slot] = hook
    mem.put_bytes(CALLER, key(caller))
    mem.put_bytes(ACTION + 0x28, key(peer))
    mem.write(ACTION + 0x3D, 1, finalize)
    mem.put_bytes(STATE + stake, struct.pack("<4Q", CAP, STAKE, head, len(staked)))
    for i, (user, amount) in enumerate(staked):
        mem.put_bytes(STAKE + 48 * ((head + i) % CAP), key(user) + struct.pack("<4xQ16x", amount))
    mem.put_bytes(STATE + links, struct.pack("<4Q", CAP, LINKS, head, len(before)))
    for i, (user, tag, other) in enumerate(before):
        mem.put_bytes(LINKS + 41 * ((head + i) % CAP), key(user) + bytes([tag]) + key(other))
    stake_before = mem.bytes_at(STAKE, CAP * 48)
    m.run(entry if outer else nested, {x.RDI: OUT, x.RSI: STATE if outer else ACTION,
                                      x.RDX: CALLER, x.RCX: ACTION if outer else STATE})
    need(mem.bytes_at(STAKE, CAP * 48) == stake_before, "stake changed")
    need((FINAL if finalize else prerequisite) in m.seen, "wrong continuation")
    tag = mem.read(OUT, 1)
    need(tag in (14, 15), "outer response")
    status = 0x1A2 if tag == 14 else mem.read(OUT + 16, 2)
    message = "-"
    if tag == 15:
        cap, ptr, size = struct.unpack("<3Q", mem.bytes_at(OUT + 24, 24))
        need(cap == size and ptr == MSG, "diagnostic")
        message = mem.bytes_at(ptr, size).decode()
    cap, ptr, start, count = struct.unpack("<4Q", mem.bytes_at(STATE + links, 32))
    need(cap == CAP and ptr == LINKS and count <= CAP, "map")
    after = []
    for i in range(count):
        row = mem.bytes_at(ptr + 41 * ((start + i) % CAP), 41)
        need(row[:20] == key(row[19]) and row[21:] == key(row[40]), "keys")
        after.append((row[19], row[20], row[40]))
    return status, message, tuple(after), tuple(m.writes)


fees = runpy.run_path("research/work-items/RE-012-i11358-daily-fee-tiers/check.py")
S = fees["S"]


class Fees(fees["Staked"]):
    def __init__(self, image, tag):
        super().__init__(image, 2, 0, 10**17)
        self.keys = []
        m = self.m
        ptr = S.H + 0x20000
        m.memory.put_bytes(S.EXCHANGE + 0x40A0, struct.pack("<4Q", 8, ptr, 0, int(tag is not None)))
        if tag is not None:
            m.memory.put_bytes(ptr, S.USER + bytes([tag]) + S.NEAR)
        m.real |= {0x4559130}
        m.memory.statics[0x64DFB50] = x.MARK_BASE + 0x64DFB50
        m.slots[x.MARK_BASE + 0x64DFB50] = compare

    def on_staked(self, m):
        need(m.regs[x.RDI] == S.EXCHANGE + 0xE78, "delegation map")
        who = self.key(m.regs[x.RSI])
        self.keys.append(who[-1])
        m.regs[x.RAX] = {S.USER: 10**13, S.NEAR: 7 * 10**13}[who]


def fee_check(image):
    old, x.decode = x.decode, S.decode_local
    try:
        for tag, keys, expected in [(None, [17], 1), (0, [17], 1), (1, [18], 7), (2, [], 0)]:
            run = Fees(image, tag)
            level = run.level()
            need(run.keys == keys and x.to_float(level) == expected, "selected stake")
            print("daily tag", tag, "key suffixes", run.keys, "level", x.to_float(level))
    finally:
        x.decode = old


def replies(image):
    u = runpy.run_path("research/work-items/RE-012-i11361-user-fees-state/verify.py")
    r = u["R"]
    for tag, label in enumerate(["requested", "tradingUser", "stakingUser", None]):
        m, heap = u["machine"](image)
        m.memory.statics[0x64DFB50] = x.MARK_BASE + 0x64DFB50
        m.slots[x.MARK_BASE + 0x64DFB50] = compare
        b = r.Builder(m, heap)
        exchange = u["Exchange"](b, u["CASES"][0][1])
        ex, user = exchange.build()
        if label:
            row = m.memory.bytes_at(user, 20) + bytes([tag]) + key(77)
            exchange.put(u["LINKS"], struct.pack("<4Q", 1, exchange.block(row), 0, 1))
        m.run(u["READER"], {x.RDI: r.REPLY, x.RSI: user, x.RDX: ex})
        need(m.memory.read(r.REPLY + 0x108, 1) == tag, "userFees tag")
        m.run(r.SELECTOR, {x.RDI: r.OUT, x.RSI: r.REPLY})
        read = lambda off: m.memory.read(r.OUT + off, 8)
        obj = json.loads(m.memory.bytes_at(read(r.BODY_PTR), read(r.BODY_LEN)))
        field = "tradingUser" if tag == 2 else "stakingUser"
        expected = {"type": label, field: "0x" + key(77).hex()} if label else None
        need(obj["stakingLink"] == expected, "userFees reply")
        print("userFees", tag, obj["stakingLink"])


def cases():
    # All pairs share the first 19 bytes. Exercise ties at the final byte.
    for rows in [
        [], [(5, 0, 3)], [(3, 0, 5)], [(3, 0, 9), (5, 0, 3)],
        [(3, 1, 9), (9, 2, 3)], [(3, 2, 9), (5, 0, 3), (9, 1, 3)],
        [(3, 1, 5), (5, 2, 3)], [(3, 2, 5), (5, 1, 3)],
        [(1, 0, 9), (4, 0, 9), (7, 0, 9), (8, 0, 9)],
        [(1, 0, 9), (3, 0, 5), (4, 0, 9), (7, 0, 9), (8, 0, 9)],
    ]:
        for caller, peer in [(3, 5), (5, 3), (3, 3)]:
            yield caller, peer, 1, [], rows
            for funds in [[], [(peer, 0)], [(1, 7), (peer, 2**64 - 1), (8, 0)], [(1, 1), (4, 7), (8, 2)]]:
                yield caller, peer, 0, funds, rows


def raw(image, va, n):
    i = image.offset(va)
    return image.blob[i:i+n]


def binding(image):
    need(raw(image, 0x79DD60 + 11, 1) == b"\x02", "signer class")
    for fn, expected in [(0x36C2FA0, 2), (0x36C5A80, 1)]:
        m = x.Machine(image)
        m.memory.write(ACTION, 8, 0x91)
        need(m.run(fn, {x.RDI: ACTION}) & 255 == expected, "vault class or weight")
    for slot, addr in [(0x64E7A80, FINAL), (0x64E7F20, REQUEST)]:
        need(image.relative()[slot] == addr, "writer relocation")
    xrefs = [(0x2BDAB7C, 0x2BDC014, 0x2C1D52E, 0x2CF8ECA),
             (0x54A3DBC, 0x55F9F10, 0x54F5EFF, 0x58C089A),
             (0x54A334C, 0x55FAFE0, 0x552C80F, 0x58C07AA)]
    for copy, sites, size in zip(COPIES, xrefs, [1306, 2206, 2206]):
        entry, nested, req = copy[:3]
        for va, length in zip(copy, (size, 232, 425)):
            need(image.exact_fde(va) == (va, va + length), "extent")
        for site, target in zip(sites, (entry, nested, req, req)):
            code = raw(image, site, 5)
            need(code[0] == 232 and site + 5 + int.from_bytes(code[1:], "little", signed=True) == target, "call")
            print(f"{site:#x} -> {target:#x}")


def encode(rows):
    return ";".join(",".join(map(str, r)) for r in rows) or "-"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    print("Linux x86-64 node #115", SHA)
    binding(image)
    fee_check(image)
    replies(image)
    rows = ["# caller peer finalize stake before status diagnostic after ordered_upserts"]
    totals = Counter()
    for i, case in enumerate(cases()):
        results = {run(image, c, outer, case, h) for c in COPIES for outer in (False, True) for h in (0, 15)}
        need(len(results) == 1, f"case {i}: path disagreement")
        status, message, after, writes = results.pop()
        caller, peer, mode, stake, before = case
        totals[message] += 1
        if status == 0x1A2:
            expected = ((peer, 1, caller), (caller, 2, peer)) if mode else ((caller, 0, peer),)
            need(writes == expected, "write order")
        else:
            need(status == 0x16F and not writes and tuple(before) == after, "rejection")
        rows.append("\t".join(map(str, (caller, peer, mode, encode(stake), encode(before), f"{status:x}",
                                        message, encode(after), encode(writes)))))
    print(len(rows)-1, "cases x 6 paths x 2 heads")
    for reason, count in sorted(totals.items()):
        print(count, reason)
    need(len(totals) == 6, "diagnostics")
    req = (3, 5, 0, [(5, 0)], [])
    finish = (5, 3, 1, [], [(3, 0, 5)])
    for case, pos, old, new in [
        (req, 0x469FE1F, 0, 2), ((3, 3, 0, [(3, 0)], []), 0x469FBEB, 0x6F, 0x6E),
        (finish, 0x46A025D, 1, 0), (finish, 0x46A02A0, 2, 1),
        ((3, 5, 0, [], []), 0x2C7877B, 0x6F, 0x6E),
    ]:
        need(raw(image, pos, 1)[0] == old, "control byte")
        expected = run(image, COPIES[0], True, case)
        actual = run(image, COPIES[0], True, case, patch={pos: new})
        need(actual != expected, "mutation escaped")
        print(f"detected {pos:#x} {old:02x}->{new:02x}")
    path = HERE / "results.tsv"
    data = ("\n".join(rows) + "\n").encode()
    if args.write:
        path.write_bytes(data)
    need(path.read_bytes() == data, "saved results differ")


if __name__ == "__main__":
    main()
