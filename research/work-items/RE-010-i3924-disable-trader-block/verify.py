#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3924. Follow node #115's disable action into the next wrapper."""
import argparse
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

G = runpy.run_path(str(WORK / "RE-010-node115-dispatch-arm-emulation/emulate.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRIES = G["load_entries"]()
COPIES = ["central", "timed", "recording"]
H = x.HEAP_BASE
EX, CALLER, PAY, OUT = H + 0x2000, H + 0x24000, H + 0x8000, H + 0x100
LINK, SEED, VAULT, SUB, ROWS, ARENA = (H + i for i in (0x25000, 0x26000, 0x27000, 0x28000, 0x30000, 0x130000))
MESSAGE = b"Trading user is not linked to this user."
REAL = {0x2A8AB70, 0x24CD450, 0x57F8FF0, 0x35BDC20, 0x4559130, 0x26DC590, 0x51D3200,
        0x1C64F90, 0x4C39500, 0x2C202B0, 0x2C206B0, 0x5551140, 0x5551540, 0x5551920,
        0x2443A40, 0x51E4C80, 0x36C30F0, 0x41D5CB0, 0x42320D0}


def key(n):
    return bytes(range(1, 20)) + bytes([n])


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


class Run:
    def __init__(self, image, copy, patch=None):
        self.copy = copy
        self.shift = 0xB70 if copy == "recording" else 0
        self.restricted = EX + self.shift + 0xB78
        self.links = EX + self.shift + 0x40A0
        self.allocations = []
        self.m = m = x.Machine(image, patch)
        self.mem = mem = m.memory
        m.real = REAL | {ENTRIES[copy, 85]["handler"]}
        m.step_limit = 400_000
        for slot in (0x64E7A78, 0x64E8E28):
            mem.statics[slot] = image.relative()[slot]
        for slot, hook in [(0x64DFB50, G["memcmp_hook"]), (0x64DF568, G["memcpy_hook"]),
                           (0x64DF508, G["memcpy_hook"]), (0x64DF480, self.allocate)]:
            mem.statics[slot] = x.MARK_BASE + slot
            m.slots[x.MARK_BASE + slot] = hook

    def allocate(self, m):
        n = m.regs[x.RDI]
        need(n in (40, 232, 328), f"allocation {n}")
        m.regs[x.RAX] = ARENA + 512 * len(self.allocations)
        self.allocations.append(n)

    def put(self, ptr, *words):
        self.mem.put_bytes(ptr, struct.pack("<" + "Q" * len(words), *words))

    def seed(self, before):
        if before:
            self.put(self.restricted, SEED, 0, len(before))
            self.mem.write(SEED + 0xE6, 2, len(before))
            self.mem.put_bytes(SEED + 8, b"".join(map(key, before)))

    def members(self):
        root, height, count = struct.unpack("<3Q", self.mem.bytes_at(self.restricted, 24))
        def walk(at, depth):
            n = self.mem.read(at + 0xE6, 2)
            need(1 <= n <= 11 and depth <= 1, "node shape")
            for i in range(n + 1):
                if depth:
                    child = self.mem.read(at + 0xE8 + 8 * i, 8)
                    yield from walk(child, depth - 1)
                if i < n:
                    value = self.mem.bytes_at(at + 8 + i * 20, 20)
                    need(value == key(value[-1]), "key prefix")
                    yield value[-1]
        keys = tuple(walk(root, height)) if root else ()
        need(len(keys) == count and sorted(set(keys)) == list(keys), "tree contents")
        return height, keys

    def relationship(self, user, trader, tag, mismatch, tree):
        peer = bytearray(key(user))
        if mismatch >= 0:
            peer[mismatch] ^= 1
        rows = [(1, 0, key(251)), (251, 0, key(1))]
        if tag >= 0:
            rows.insert(1, (trader, tag, bytes(peer)))
        if tree:
            self.put(self.links, 1 << 63, LINK, 0, len(rows))
            self.mem.write(LINK + 0xE6, 2, len(rows))
            for i, (n, flag, owner) in enumerate(rows):
                self.mem.put_bytes(LINK + 8 + i * 20, key(n))
                self.mem.put_bytes(LINK + 0xE8 + i * 21, bytes([flag]) + owner)
        else:
            self.put(self.links, 4, LINK, 3, len(rows))
            for i, (n, flag, owner) in enumerate(rows):
                self.mem.put_bytes(LINK + 41 * ((i + 3) % 4), key(n) + bytes([flag]) + owner)

    def disable(self, user, trader, outer):
        m, mem = self.m, self.mem
        args = {x.RDI: OUT, x.RSI: EX if outer else PAY, x.RDX: CALLER, x.RCX: PAY if outer else EX}
        mem.put_bytes(CALLER, key(user))
        mem.put_bytes(PAY + 0x28, key(trader))
        mem.put_bytes(OUT, bytes(128))
        m.seen.clear()
        row = ENTRIES[self.copy, 85]
        fixed = mem.bytes_at(LINK, 0x300), mem.bytes_at(self.links, 32)
        need(m.run(row["wrapper" if outer else "handler"], args) == OUT, "sret")
        need((row["handler"] in m.seen) == (mem.read(OUT + 16, 2) != 0x120), "handler boundary")
        need(fixed == (mem.bytes_at(LINK, 0x300), mem.bytes_at(self.links, 32)), "link changed")
        tag = mem.read(OUT, 1)
        need(tag in (14, 15), "response")
        status = 0x1A2 if tag == 14 else mem.read(OUT + 16, 2)
        if status == 0x16F:
            size, ptr, length = struct.unpack("<3Q", mem.bytes_at(OUT + 24, 24))
            need(size == length == 40 and mem.bytes_at(ptr, length) == MESSAGE, "diagnostic")
        return status, self.members()


class Reached(Exception):
    pass


# A permitted continuation is identified by the exact call, without
# attempting to execute the order, cancellation or other nested action.
NEXT = {
    2: (0x2784740, 0x50FA3B0, 0x50FA240),
    3: (0x27852B0, 0x50FB610, 0x50F9480),
    4: (0x2785A10, 0x50FAE20, 0x50FB250),
    12: (0x2785B80, 0x50FBA80, 0x50F9720),
    14: (0x27848B0, 0x50FA0D0, 0x50F9E10),
    18: (0x2C2CB40, 0x5569580, 0x5569C10),
    35: (0x2785B80, 0x50FBA80, 0x50F9720),
    36: (0x2785B80, 0x50FBA80, 0x50F9720),
    52: (0x2BDB5B0, 0x4E10080, 0x4E0FD10),
}


def stop(m):
    raise Reached


def alias(r, who, kind, target):
    mem = r.mem
    base = EX + r.shift
    hops = {
        "direct": [],
        "sub": [],
        "leader": [(who, target)],
        "leader2": [(who, 112), (112, target)],
        "leader3": [(who, 112), (112, 113), (113, target)],
        "conflict": [(who, 112)],
        "miss": [(123, 124)],
        "source": [(who, 112)],
    }[kind]
    r.put(base + 0xA18, 4, VAULT, 0, len(hops))
    for i, (user, owner) in enumerate(sorted(hops)):
        mem.put_bytes(VAULT + i * 208, key(user))
        mem.put_bytes(VAULT + i * 208 + 0xB8, key(owner))
    if kind in ("sub", "conflict", "miss"):
        r.put(base + 0x3CA0, 1, SUB, 1)
        mem.put_bytes(SUB + 8, key(who))
        mem.put_bytes(SUB + 28, key(target))


def follow(r, index, who=15, flags=(0,), nested=0):
    m, mem = r.m, r.mem
    mem.put_bytes(PAY, bytes(0x300))
    mem.put_bytes(OUT, bytes(0x90))
    mem.put_bytes(CALLER, key(who))
    rcx = PAY
    if index == 52:
        mem.write(PAY + 0x18, 8, G["NEST"])
        mem.write(G["NEST"], 8, 0x86 + nested)
    if index in (2, 3, 4, 14):
        width = {2: 80, 3: 16, 4: 24, 14: 56}[index]
        r.put(PAY, len(flags), ROWS, len(flags))
        if index in (2, 14):
            for i, flag in enumerate(flags):
                mem.write(ROWS + width * i + width - 2, 1, flag)
    if index in (12, 36):
        mem.write(PAY + (0x4E if index == 12 else 0x4D), 1, flags[0])
    m.calls = {}
    if index in NEXT:
        target = NEXT[index][COPIES.index(r.copy)]
        m.calls[target] = stop
    entry = ENTRIES[r.copy, index]["wrapper"]
    m.seen.clear()
    try:
        m.run(entry, {x.RDI: OUT, x.RSI: EX, x.RDX: CALLER, x.RCX: rcx, x.R8: 0})
    except Reached:
        return f"{target:x}"
    tag = mem.read(OUT, 1)
    return f"{mem.read(OUT + 16, 2):x}" if tag == 15 else f"tag{tag:x}"


FULL = tuple(range(10, 32, 2))


def cases():
    # Asymmetric rows probe exactly which side is read. The node tests
    # additionally exercise requests followed by real reciprocal writes.
    for tag in (-1, 0, 1, 2):
        for before in ((), (15,), (11, 21), FULL):
            yield tag, -1, 15, before
    for mismatch in range(20):
        yield 1, mismatch, 15, (11, 21)
    for trader in range(9, 33, 2):
        yield 1, -1, trader, FULL
    for trader in FULL:
        yield 1, -1, trader, FULL


def attempt(image, copy, outer, tree, case, patch=None):
    tag, mismatch, trader, before = case
    r = Run(image, copy, patch)
    r.seed(before)
    r.relationship(250, trader, tag, mismatch, tree)
    first = r.disable(250, trader, outer)
    alloc = tuple(r.allocations)
    second = r.disable(250, trader, outer)
    need(first == second, "repeat changed state")
    if first[0] == 0x1A2:
        need(tuple(r.allocations) == alloc, "duplicate allocated")
    need(r.members() == first[1], "unexpected change")
    return first, alloc


def sequence(image, copy, index, kind, flags, nested, patch=None):
    r = Run(image, copy, patch)
    r.seed(FULL)
    r.relationship(250, 15, 1, -1, False)
    need(r.disable(250, 15, True)[0] == 0x1A2, "initial restriction")
    before = r.members()
    who = 15 if kind in ("direct", "source") else 108
    alias(r, who, kind, 15)
    answer = follow(r, index, who, flags, nested)
    need(r.members() == before, "subsequent wrapper changed restrictions")
    return answer


def probes():
    for idx in range(92):
        yield idx, "0", (0,), 0, "next" if idx in (3, 4, 18, 35) else "120"
    for idx in (2, 14):
        for pattern in ("", "1", "11", "01", "10"):
            yield idx, pattern or "-", tuple(map(int, pattern)), 0, "120" if "0" in pattern else "next"
    for idx in (12, 36):
        yield idx, "1", (1,), 0, "next"
    for n, code in [(10_000, "120"), (10_001, "158")]:
        yield 2, f"0x{n}", (0,) * n, 0, code
    yield 52, "cancel", (0,), 3, "next"


def raw(img, site, size):
    pos = img.offset(site)
    return img.blob[pos:pos+size]


def bindings(img):
    need(raw(img, 0x79DD60 + 85, 1) == b"\x02", "any signer")
    for fn, value in [(0x36C2FA0, 2), (0x36C5A80, 1), (0x36C30F0, 0)]:
        m = x.Machine(img)
        m.memory.write(PAY, 8, 0xDB)
        need(m.run(fn, {x.RDI: PAY}) & 255 == value, "classifier")
    for slot, target in [(0x64E7A78, 0x36C30F0), (0x64E8E28, 0x41D5CB0), (0x64DF480, 0x6355830)]:
        need(img.relative()[slot] == target, "relocation")
    sites = [(0x2BDAEF3, 0x2BDC5EF, 0x2C14C8C), (0x54A4133, 0x55FA4EB, 0x5518EE0),
             (0x54A36C3, 0x55FB5BB, 0x5527520)]
    for copy, calls, lengths in zip(COPIES, sites, [(1061, 704), (1906, 421), (1906, 421)]):
        row = ENTRIES[copy, 85]
        wrapper, handler = row["wrapper"], row["handler"]
        for addr, size in zip((wrapper, handler), lengths):
            need(img.exact_fde(addr) == (addr, addr + size), "extent")
        for site, addr in zip(calls, (wrapper, handler, handler)):
            need(raw(img, site, 5) == b"\xe8" + struct.pack("<i", addr - site - 5), "xref")
            print(f"{site:#x} -> {addr:#x}")


def encode(items):
    return ",".join(map(str, items)) or "-"


def controls(image):
    def run_at(pos, old, new, operation):
        need(raw(image, pos, 1)[0] == old, f"wrong control {pos:#x}")
        need(operation(None) != operation({pos: new}), "control escaped")
        print(f"detected {pos:#x} {old:02x}->{new:02x}")
    for va, old, new, tag, tree in [
        (0x2CFEA05, 1, 2, 1, True), (0x2CFEA59, 1, 2, 1, False),
        (0x2CFEAD4, 0x6F, 0x6E, -1, False), (0x2CFEA91, 0xFF, 0xFE, 1, False)
    ]:
        run_at(va, old, new, lambda patch: attempt(image, "central", True, tree, (tag, -1, 15, ()), patch))
    for va, old, new, idx, flags in [
        (0x2C114DE, 0x20, 0x21, 0, (0,)), (0x2C16A1E, 0x36, 0x37, 14, (1,)),
        (0x2C12163, 0x11, 0x10, 2, (0,) * 10_000)
    ]:
        run_at(va, old, new, lambda patch: sequence(image, "central", idx, "direct", flags, 0, patch))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    print("RE-010 #3924 Linux x86-64 node #115", SHA)
    bindings(image)
    lines = ["# tag mismatch trader before status height after allocation_sizes"]
    outcomes = []
    for case in cases():
        observations = {attempt(image, copy, outer, tree, case)
                        for copy in COPIES for outer in (False, True) for tree in (False, True)}
        need(len(observations) == 1, f"paths disagree {case}")
        (status, (height, after)), alloc = observations.pop()
        tag, mismatch, trader, before = case
        outcomes.append(status)
        lines.append("\t".join(map(str, [tag, mismatch, trader, encode(before), f"{status:x}", height,
                                         encode(after), encode(alloc)])))
    print(len(outcomes), "inputs x 6 entries x 2 link layouts x first and repeat",
          outcomes.count(0x1A2), "accepted", outcomes.count(0x16F), "rejected per path")
    gates = ["# index variant flags relation central timed recording"]
    for idx, pattern, flags, nested, expected in probes():
        for kind in ("direct", "source", "sub", "leader", "leader2", "miss"):
            results = []
            for col, copy in enumerate(COPIES):
                actual = sequence(image, copy, idx, kind, flags, nested)
                want = f"{NEXT[idx][col]:x}" if expected == "next" else expected
                need(actual == want, f"{copy} {idx} {pattern} {kind}: got {actual}, want {want}")
                results.append(actual)
            gates.append("\t".join([str(idx), ENTRIES["central", idx]["variant"], pattern, kind, *results]))
    print(len(gates)-1, "rows x 3 copies after insertion, 92 distinct action indices")
    for copy in COPIES:
        for how in ("leader3", "conflict"):
            need(sequence(image, copy, 0, how, (0,), 0) == "tage", "excessive alias lookup")
        r = Run(image, copy)
        r.relationship(250, 15, 1, -1, True)
        need(follow(r, 0, 15) == "tage", "noop before")
        need(r.disable(250, 15, True)[0] == 0x1A2, "disable")
        need(follow(r, 0, 15) == "120", "noop after")
        need(r.disable(15, 250, True)[0] == 0x120, "restriction must precede link check")
    print("three copies: before/after, reversal, two-hop limit and vault precedence ok")
    controls(image)
    for name, rows in [("results.tsv", lines), ("gates.tsv", gates)]:
        path = HERE / name
        data = ("\n".join(rows) + "\n").encode()
        if args.write:
            path.write_bytes(data)
        need(path.read_bytes() == data, name)


if __name__ == "__main__":
    main()
