#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3924. Interpret reward claims from the six node #115 dispatch entries."""
from pathlib import Path
import argparse
from collections import Counter
from random import Random
import runpy
import struct

HERE = Path(__file__).resolve().parent
g = runpy.run_path(str(HERE.parent / "RE-004-node115-referral-rewards-scale-emulation-115/verify.py"))
trees = runpy.run_path(str(HERE.parent / "RE-004-i3913-referral-ledger-writers/verify.py"))
x, require, raw = g["x"], g["require"], g["raw"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H, USER, MAX = g["H"], g["USER"], g["U64"]
CTX, SPECS, SPOT, COUNTER, PRICES = (H + i for i in (0x14000, 0x28000, 0x1C000, 0x1D000, 0x1E000))
META, STAMP = CTX + 0x90, struct.pack("<III", 16588825, 1, 234000000)
SLOT, WRITER = 0x64E7A18, 0x3C17FC0
# Wrapper, call site, handler, fee tracker, admission gates.
COPIES = [
    (0x2C03ED0, 0x2C041B0, 0x2BFB830, 0x7D8, 0x2C202B0, 0x2C206B0),
    (0x5507B80, 0x550817C, 0x54E2920, 0x7D8, 0x5551140, 0x5551540),
    (0x550AC60, 0x550B25C, 0x54E3030, 0x1348, 0x5551140, 0x5551920),
]
# Name, size decimals, wei decimals, optional entry price, valuation price.
TOKENS = [(b"ZERO", 2, 8, None, 0), (b"ONE", 3, 6, None, 12345),
          (b"ALT", 2, 4, 200, 10000), (b"HYPE", 2, 4, 0, 10000),
          (b"BIG", 0, 19, None, 0), (b"TINY", 0, 0, 1, 123)]
WIDE = TOKENS + [(b"STD", 2, 8, None, 0)] * 34
U = 100_000_000


class Run(g["ClaimRun"]):
    def __init__(self, image, case, copy, patch=None, tree=False):
        present, rows, counter, base_width = case
        super().__init__(image, ("claim", present, [r[:3] for r in rows], 6, 1, None), patch)
        outer, call, handler, offset, first, second = copy
        self.offset = offset
        m = self.m
        mem = self.mem = m.memory
        self.specs = WIDE if len(rows) == 40 else TOKENS
        self.tree = tree
        if tree:
            heap = trees["Heap"](mem)
            heap.next = H + 0x30000
            contents = [(k, (0, pending, claimed, 17, 23, 31)) for k, pending, claimed, _, _ in rows]
            trees["put_tree"](mem, heap, g["ENTRY_AT"] + 0xA0, contents, [9, 9, 9, 10])
        self.ptr = H + 0x20000
        self.tokens = []
        self.events = []
        self.gates = []
        self.active_token = None
        self.token_rows = rows
        mem.put_bytes(CTX, bytes(0xB000))
        mem.put_bytes(CTX + 0x60, STAMP)
        mem.write(META + 0x20, 8, SPECS)
        mem.write(META + 0x28, 8, len(self.specs))
        mem.write(COUNTER + 0x10, 8, counter)
        for key, (name, size, width, entry, mark) in enumerate(self.specs):
            if key == 0:
                width = base_width
            ptr = SPECS + key * 344
            mem.put_bytes(ptr + 0x80, name)
            mem.put_bytes(ptr + 0x30, struct.pack("<QQQBB", len(name), ptr + 0x80, len(name), size, width))
        prices = [(k, v[3]) for k, v in enumerate(self.specs) if v[3] is not None]
        mem.put_bytes(CTX + 0x318, struct.pack("<4Q", len(prices), PRICES, 0, len(prices)))
        for i, (key, price) in enumerate(prices):
            mem.put_bytes(PRICES + 16 * i, struct.pack("<QQ", key, price))
        for key, _, _, total, basis in rows:
            mem.put_bytes(SPOT + key * 32, struct.pack("<QQQ", total, 0, basis))

        def hook(slot, fn):
            mem.statics[slot] = x.MARK_BASE + slot
            m.slots[x.MARK_BASE + slot] = fn

        for slot, target in [(SLOT, WRITER), (0x64E7168, 0x3C49360), (0x64E71B8, 0x434F790),
                             (0x64E5050, 0x421B2E0), (0x64DFAF8, 0x63EFEC0)]:
            require(image.relative()[slot] == target, "relocation")
            mem.statics[slot] = target
            m.real |= {target}
        m.real |= {handler, 0x4217E60, 0x45547E0, 0x3BFA910, 0x434F660, 0x2A8A8E0,
                   0x2A8AB70, 0x24CD450, 0x57F8FF0}
        hook(0x64DF480, self.allocate)
        hook(0x64DF508, self.copy)
        hook(0x64DF4A0, self.release)
        hook(0x64E78D0, self.mark)
        hook(0x64E5A60, self.no_pair)
        hook(0x64EBC18 if offset == 0x1348 else 0x64E6AD0, self.event)
        m.calls.update({first: lambda vm: self.gate(vm, 1), second: lambda vm: self.gate(vm, 2),
                        0x3CCABB0: self.token, 0x3F16820: self.balance, 0x3C003C0: self.index})
        for h, probe, entry, table, address in [
                (0x4717440, 0x3EE69C0, 0x4717FB0, CTX + 0x3F0, H + 0x1F000),
                (0x2B6E540, 0x26FE6D0, 0x26F6BD0, CTX + 0x968, COUNTER),
                (0x4EF4560, 0x4EFF000, 0x582C250, CTX + offset + 0x190, COUNTER)]:
            m.calls[h] = self.hash_user
            m.calls[probe] = lambda vm, table=table: self.probe(vm, table)
            m.calls[entry] = lambda vm, table=table, address=address: self.entry(vm, table, address)

    def on_overflow(self, m):
        require(m.regs[x.RDI] == 0 and m.regs[x.RSI] in (0x6487460, 0x6493A00), "addition overflow")
        self.overflows += 1

    def on_lookup(self, m):
        require(m.regs[x.RDI] == CTX + self.offset + 0xB0 and self.user(m.regs[x.RSI]), "fee map")
        m.regs[x.RAX] = g["ENTRY_AT"] if self.present else 0

    def user(self, ptr):
        return self.mem.bytes_at(ptr, 20) == USER

    def gate(self, m, n):
        require(m.regs[x.RSI] == CTX and self.user(m.regs[x.RDX]), "admission")
        self.gates.append(n)
        self.mem.write(m.regs[x.RDI], 2, 0x1A2)

    def hash_user(self, m):
        require(self.user(m.regs[x.RDX]), "hash")
        m.regs[x.RAX] = 123

    def probe(self, m, table):
        require(m.regs[x.RDI] == table + 24 and m.regs[x.RSI] == 123, "probe")
        require(self.user(self.mem.read(m.regs[x.RDX], 8)), "probe user")
        m.regs[x.RAX] = 1

    def entry(self, m, table, address):
        require(self.mem.bytes_at(m.regs[x.RDI], 24) == struct.pack("<QQQ", 0, table, 1), "occupied")
        m.regs[x.RAX] = address

    def token(self, m):
        require(m.regs[x.RSI] == H + 0x1F000, "spot account")
        self.active_token = m.regs[x.RDX]
        self.mem.write(m.regs[x.RDI], 8, self.active_token)

    def balance(self, m):
        require(self.mem.read(m.regs[x.RDI], 8) == self.active_token, "balance index")
        m.regs[x.RAX] = SPOT + self.active_token * 32

    def index(self, m):
        require(m.regs[x.RDI] == CTX + 0x610 and self.user(m.regs[x.RSI]), "token set")
        require(m.regs[x.RDX] == self.active_token, "insert key")
        self.tokens.append(self.active_token)

    def allocate(self, m):
        require(m.regs[x.RDI] in (3, 4, 20), "allocation")
        m.regs[x.RAX] = self.ptr
        self.ptr += 32

    def copy(self, m):
        dst, src, n = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        require(self.mem.bytes_at(src, n) == self.specs[self.active_token][0], "token name")
        self.mem.copy(dst, src, n)
        m.regs[x.RAX] = dst

    def release(self, m):
        require(m.regs[x.RDI] == g["VEC_BUF"] + (self.vec_cap - m.regs[x.RSI] // 16) * 16, "pair buffer")

    def mark(self, m):
        require(m.regs[x.RDI] == CTX + 0x80 and m.regs[x.RSI] == self.active_token, "mark")
        m.regs[x.RAX] = self.specs[self.active_token][4]

    def no_pair(self, m):
        require(m.regs[x.RSI] == META + 0x48 and m.regs[x.RDX] == self.active_token, "book lookup")
        self.mem.write(m.regs[x.RDI] + 8, 1, 2)

    def event(self, m):
        recorder, recipients, time, context, data = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
        read = self.mem.read
        require(recorder == CTX + (0x7C0 if self.offset == 0x1348 else 0xB9B), "recorder")
        require(read(recipients + 16, 8) == 1 and self.user(read(recipients + 8, 8)), "recipient")
        require(self.mem.bytes_at(time, 12) == STAMP and self.mem.bytes_at(context, 32) == bytes(32), "context")
        require(read(data, 8) == (1 << 63) + 17, "claim event")
        label = self.mem.bytes_at(read(data + 16, 8), read(data + 24, 8)).decode()
        self.events.append((self.active_token, label, read(data + 32, 8)))

    def replay(self, copy, outer):
        m, mem = self.m, self.mem
        m.run(copy[0 if outer else 2], {x.RDI: g["OUT_AT"], x.RSI: CTX, x.RDX: g["USER_AT"]})
        require(WRITER in m.seen and copy[2] in m.seen, "handler and writer")
        require(mem.read(COUNTER + 24, 8) == 0, "secondary counter")
        require(self.gates == ([1, 2] if outer else []), "admission order")
        require(self.tokens == [e[0] for e in self.events], "credit order")
        reply = g["OUT_AT"]
        if outer:
            tag = mem.read(reply, 1)
            require(tag in (14, 15), "outer response")
            status = 0x1A2 if tag == 14 else mem.read(reply + 16, 2)
        else:
            status = mem.read(reply, 2)
        after = []
        observed = []
        if self.tree:
            root = mem.read(g["ENTRY_AT"] + 0xA8, 8)
            trees["read_tree"](mem, root, 1, None, 0, observed, Counter())
        else:
            for i in range(len(self.token_rows)):
                at = g["DEQUE_BUF"] + 56 * ((self.head + i) % self.cap)
                observed.append((mem.read(at, 8), struct.unpack("<6Q", mem.bytes_at(at + 8, 48))))
        require(len(observed) == len(self.token_rows), "row count")
        for (k, words), before in zip(observed, self.token_rows):
            require(k == before[0] and words[0] == 0, "token key and volume")
            require(words[3:] == ((17, 23, 31) if self.tree else (0, 0, 0)), "unrelated fee words")
            require(mem.read(SPOT + k * 32 + 8, 8) == 0, "spot hold")
            after.append((k, words[1], words[2], mem.read(SPOT + k * 32, 8), mem.read(SPOT + k * 32 + 16, 8)))
        return status, tuple(after), mem.read(COUNTER + 16, 8), tuple(self.events)


def cases():
    # key, pending, already claimed, spot total, entry notional
    def row(k, pending, claimed=0, total=0, basis=0):
        return (k, pending, claimed, total, basis)

    signed_max = (1 << 63) - 1
    yield False, [], 0, 8
    yield True, [], 17, 8
    yield True, [row(0, 0, 123)], 0, 8
    yield True, [row(0, U - 1)], 0, 8
    yield True, [row(0, U)], 0, 8
    yield True, [row(0, U + 1, 7, MAX, 99)], signed_max - 1, 8
    yield True, [row(0, U, MAX), row(1, 1_000_000, 0, 2), row(2, 10_000, 5, 7, 11), row(3, 9_999)], 1, 8
    yield True, [row(2, 10**17), row(3, 10**17, 0, 10, 42)], 0, 8
    yield True, [row(4, MAX)], 0, 6
    yield True, [row(4, MAX), row(5, 1)], 0, 8
    yield True, [row(k, MAX) for k in range(6)], 0, 8
    yield True, [row(1, MAX), row(2, 10_000, 12, 100, MAX)], 19, 8
    rng = Random(WRITER)
    for _ in range(116):
        base = rng.choice((6, 8, 9))
        rows = []
        for key in range(len(TOKENS)):
            if not rng.randrange(3):
                continue
            width = TOKENS[key][2] if key else base
            bound = min(MAX, U * 10**width // 10**base)
            pending = rng.choice([0, max(0, bound - 1), bound, min(bound + 1, MAX), MAX, rng.getrandbits(64)])
            value = lambda: rng.choice([0, 0, 1, MAX, rng.getrandbits(64)])
            rows.append(row(key, pending, value(), value(), value()))
        yield True, rows, rng.choice([0, 1, signed_max - 1, rng.getrandbits(63)]), base


    # The same 40 sorted rows in a wrapping deque and four-leaf tree.
    for paid in ((), (0, 9, 19, 29, 39), range(40)):
        yield True, [row(k, U if k in paid else 0, k, k + 1) for k in range(40)], 0, 8


def encode(rows):
    return ";".join(",".join(map(str, row)) for row in rows) or "-"


class MissingToken(Exception):
    pass


def check_missing_token(image):
    # A reachable bounds diagnostic. Stop before unwinding. Examine the
    # first payment at the instant the second token fails metadata lookup.
    case = (True, [(0, U, 19, 25, 0), (6, U, 0, 0, 0)], 0, 8)

    def fail(m):
        require(m.regs[x.RDI] == 0x64768D8 and 0x3C49420 in m.seen, "token bounds location")
        raise MissingToken

    for copy in COPIES:
        for outer in (False, True):
            run = Run(image, case, copy)
            run.mem.statics[0x64DF830] = x.MARK_BASE + 0x830
            run.m.slots[x.MARK_BASE + 0x830] = fail
            try:
                run.replay(copy, outer)
            except MissingToken:
                first = g["DEQUE_BUF"] + 56 * run.head
                require(run.mem.read(first + 16, 8) == 0 and run.mem.read(first + 24, 8) == U + 19, "first debit")
                require(run.mem.read(SPOT, 8) == 25 and not run.events and not run.tokens, "premature delivery")
            else:
                raise ValueError("missing metadata was accepted")
    print("missing token 6 x 6 paths: 0x3c49420, first pending=0 claimed=100000019, spot=25, no events")


def main(write):
    image = x.load_image(x.BINARY, SHA)
    require(raw(image, 0x79DD60 + 5, 1) == b"\x03", "known user")
    require(image.exact_fde(WRITER) == (WRITER, 0x3C18252), "writer FDE")
    print("RE-010 #3924 claimRewards Linux x86-64 #115", SHA)
    xrefs = [(0x2BDADBD, 0x2BDC41B), (0x54A3FFD, 0x55FA317), (0x54A358D, 0x55FB3E7)]
    for copy, (direct, nested), size, length in zip(COPIES, xrefs, (1151, 1986, 1986), (1514, 1798, 1798)):
        start, call, handler, offset, _, _ = copy
        require(image.exact_fde(start) == (start, start + size), "wrapper FDE")
        require(image.exact_fde(handler) == (handler, handler + length), "handler FDE")
        for site, target in [(direct, start), (nested, handler), (call, handler)]:
            require(raw(image, site, 1) == b"\xe8" and site + 5 + int.from_bytes(
                raw(image, site + 1, 4), "little", signed=True) == target, "direct call")
        print(f"{direct:#x} -> {start:#x} at {call:#x} and {nested:#x} -> {handler:#x}"
              f" tracker +{offset:#x} -> [{SLOT:#x}] -> {WRITER:#x}")
    check_missing_token(image)
    inputs = list(cases())
    lines = ["# present rows counter width status rows_after counter_after events"]
    observations = []
    for i, case in enumerate(inputs):
        results = [Run(image, case, c).replay(c, outer) for c in COPIES for outer in (False, True)]
        if len(case[1]) == 40:
            results += [Run(image, case, c, tree=True).replay(c, outer) for c in COPIES for outer in (False, True)]
        require(len(set(results)) == 1, f"case {i} dispatch path mismatch")
        observations.append(results[0])
        status, after, final, events = results[0]
        present, rows, counter, width = case
        lines.append("\t".join(map(str, [int(present), encode(rows), counter, width,
                                         f"{status:x}", encode(after), final, encode(events)])))
    print(len(inputs), "deque cases and 3 tree repeats x 6 paths", sorted(Counter(hex(v[0]) for v in observations).items()))
    print("events per path", sum(len(v[3]) for v in observations))
    # Single-byte overlays on private interpreter instruction reads only.
    # Each must change a saved value, even when the status still succeeds.
    controls = [
        (0, 0, 0x3C18049, 0xAA, 0xAB), (4, 0, 0x3C1811F, 0x00, 0x01),
        (4, 0, 0x3C18139, 0x93, 0x97), (4, 0, 0x3C1814C, 0, 1),
        (6, 0, 0x3C18161, 0x10, 0x18), (6, 0, 0x3BFABB1, 0x10, 0x18),
        (4, 0, 0x2BFBAE7, 2, 3), (7, 0, 0x2BFBB30, 0x23, 0x22),
        (4, 0, 0x421B3CB, 0x55, 0x56), (4, 2, 0x54E3417, 11, 10),
    ]
    for i, n, va, old, new in controls:
        require(raw(image, va, 1) == bytes([old]), f"control byte {va:#x}")
        try:
            result = Run(image, inputs[i], COPIES[n], {va: new}).replay(COPIES[n], False)
        except ValueError as error:
            if va != 0x3C18161 or str(error) != "unrelated fee words":
                raise
            print(f"case {i} overlay {va:#x} {old:02x}->{new:02x}", error)
            continue
        fields = ["status", "rows", "counter", "events"]
        changed = [name for name, a, b in zip(fields, observations[i], result) if a != b]
        require(changed, f"undetected {va:#x}")
        print(f"case {i} overlay {va:#x} {old:02x}->{new:02x}", ",".join(changed))
    expected = "\n".join(lines) + "\n"
    path = HERE / "results.tsv"
    if write:
        path.write_text(expected)
    require(path.read_text() == expected, "saved observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
