#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11358: what #115's move_token 0x2a83ef0 does, from entry to return.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The pinned ELF is read as data and never executed. tools/x86_115.py interprets 0x2a83ef0 from its own
bytes together with the vault ring search 0x24cd450, the spot user lookup 0x4716cc0 (zero or one user),
the token ring search 0x45584b0 and the undo 0x2a83e50. Hooks, each checking its arguments: the counter
hash 0x2b6e540, entry 0x26f7eb0 and or_default 0x26f6ff0; memcmp (slot 0x64dfb50); the withdrawable
amount (slot 0x64e7178 -> 0x447c3b0); the saturation report (slot 0x64e4ea8 -> 0x4524e40); the leg
0x2a82ea0; format (slot 0x64df6e8); the drops 0x2aae850 and 0x44e0810; the allocator and the unwrap.

    python3 -B research/work-items/RE-012-i11358-move-token/verify.py [--write]

Prints observations.txt. --write also writes vectors.tsv, which src/hl-node reads in its tests.
"""
import itertools
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI  # noqa: E402

ENTRY, RING_FIND, SPOT_USER, TOKEN_FIND, UNDO = 0x2A83EF0, 0x24CD450, 0x4716CC0, 0x45584B0, 0x2A83E50
HASH, ENTRY_OF, OR_DEFAULT, LEG, ERR_DROP, WORD_DROP = 0x2B6E540, 0x26F7EB0, 0x26F6FF0, 0x2A82EA0, 0x2AAE850, 0x44E0810
ALLOC, DEALLOC, ALLOC_ERR, UNWRAP, MEMCMP = 0x64DF480, 0x64DF4A0, 0x64DF498, 0x64DF6A0, 0x64DFB50
WITHDRAWABLE, REPORT, FORMAT, DISPLAY_SLOT, ONCE_STATE, DEFAULT = (
    0x64E7178, 0x64E4EA8, 0x64DF6E8, 0x64E28A0, 0x64FD9A8, 0x64FD958)
DISPLAY = 0x46EF710  # RELATIVE addend of 0x64e28a0: <L1Error as Display>::fmt
TO_SPOT_TEMPLATE, FROM_SPOT_TEMPLATE = 0x432BCB, 0x438C95
LOC_DEX, LOC_LIMIT, LOC_NTL, LOC_WEI = 0x648B990, 0x6446EE0, 0x6446EF8, 0x6487478
LOCATIONS = {LOC_DEX: "clearinghouses.rs:11:29", LOC_LIMIT: "qtys/mod.rs:847:1",
             LOC_NTL: "impl_ntl.rs:70:1", LOC_WEI: "impl_wei.rs:6:1"}
OK, TEXT, WORD = 0x1A2, 0x17D, 0x156
LEG_ERR = 0xF1
MIN = 1 << 63
M64 = (1 << 64) - 1

EX = HEAP_BASE + 0x10000
USER = HEAP_BASE + 0x100
TMP_MARK = 0x7E57
COUNTERS = HEAP_BASE + 0x200
DEXES = HEAP_BASE + 0x20000
VAULTS = HEAP_BASE + 0x30000
SPOT = HEAP_BASE + 0x40000
NODES = HEAP_BASE + 0x50000
ARENA = HEAP_BASE + 0x80000
USED = 0x100000
U = bytes(range(0x41, 0x55))
STRIDE = 0x510


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def s64(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def address(n):
    """A 20-byte key that sorts by n (big-endian), with U at n = 0x40."""
    return U if n == 0x40 else bytes([n]) * 20


class Run:
    def __init__(self, image, patches=None):
        m = self.m = X.Machine(image, patches)
        m.real = frozenset({ENTRY, RING_FIND, SPOT_USER, TOKEN_FIND, UNDO})
        for slot, hook in ((ALLOC, self.alloc), (DEALLOC, self.dealloc), (ALLOC_ERR, self.alloc_err),
                           (UNWRAP, self.unwrap), (MEMCMP, self.memcmp), (WITHDRAWABLE, self.withdrawable),
                           (REPORT, self.report), (FORMAT, self.format)):
            fake = 0xC0DE1000 + slot - 0x64DF000
            m.memory.statics[slot] = fake
            m.slots[fake] = hook
        m.memory.statics[DISPLAY_SLOT] = DISPLAY
        m.memory.statics[ONCE_STATE] = 0  # once cell complete
        m.memory.statics[DEFAULT] = 0  # empty default collection: ring with no elements
        m.memory.statics[DEFAULT + 0x18] = 0
        m.calls.update({HASH: self.hash, ENTRY_OF: self.entry_of, OR_DEFAULT: self.or_default,
                        LEG: self.leg, ERR_DROP: self.err_drop, WORD_DROP: self.word_drop})

    # allocator -------------------------------------------------------
    def alloc(self, m):
        size = m.regs[RDI]
        require(0 < size < 0x10000, "allocation size")
        ptr = self.next_free
        self.next_free += (size + 15) & ~15
        self.live[ptr] = size
        m.regs[RAX] = ptr

    def dealloc(self, m):
        raise SystemExit("FAIL: deallocation inside move_token")

    def alloc_err(self, m):
        raise SystemExit("FAIL: allocation failure path")

    def unwrap(self, m):
        require(m.regs[RSI] == 0x2B, "unwrap message length")
        loc = m.regs[R8]
        require(loc in (LOC_DEX, LOC_LIMIT), "unwrap location")
        if loc == LOC_DEX:
            require(m.memory.read(m.regs[RDX], 2) == WORD, "unwrap error word")
        self.trace.append(("panic", LOCATIONS[loc]))
        raise X.Panicked("unwrap")

    # hooks -----------------------------------------------------------
    def memcmp(self, m):
        require(m.regs[RDX] == 20, "memcmp length")
        a, b = m.memory.bytes_at(m.regs[RDI], 20), m.memory.bytes_at(m.regs[RSI], 20)
        m.regs[RAX] = (a > b) - (a < b) & M64

    def hash(self, m):
        require(m.regs[RDI] == 0x5EED1 and m.regs[RSI] == 0x5EED2, "hash keys +0x9e8/+0x9f0")
        m.regs[RAX] = 0x4A54

    def entry_of(self, m):
        require(m.regs[RSI] == EX + 0x9B0 and m.regs[RDX] == 0x4A54, "entry map and hash")
        require(m.memory.bytes_at(m.regs[RCX], 20) == U, "entry key")
        m.memory.write(m.regs[RDI], 8, TMP_MARK)

    def or_default(self, m):
        require(m.memory.read(m.regs[RDI], 8) == TMP_MARK, "or_default takes the entry")
        m.regs[RAX] = COUNTERS

    def withdrawable(self, m):
        rec = m.regs[RDI]
        i = (rec - DEXES) // STRIDE
        require(DEXES <= rec and (rec - DEXES) % STRIDE == 0 and i < len(self.case["dexes"]), "withdrawable dex")
        require(m.memory.bytes_at(m.regs[RSI], 20) == U, "withdrawable user copy")
        require(m.regs[RDX] & 0xFFFFFFFF == 4, "withdrawable third argument")
        require(m.regs[RCX] & 0xFF == self.case["dexes"][i]["lev"], "withdrawable byte +0x509")
        self.trace.append(("withdrawable", i))
        m.regs[RAX] = self.case["dexes"][i]["withdrawable"] & M64

    def report(self, m):
        require(m.regs[RDI] & 0xFFFFFFFF == 0, "report argument")
        self.trace.append(("report", LOCATIONS[m.regs[RSI]]))

    def leg(self, m):
        mem = m.memory
        require(m.regs[RSI] == EX and m.regs[RCX] == USER, "leg state and user")
        flag = m.regs[R8] & 0xFF
        self.trace.append(("leg", m.regs[RDX], flag, m.regs[R9]))
        n = sum(1 for t in self.trace if t[0] == "leg") - 1
        ok = self.case["legs"][n] if n < len(self.case["legs"]) else True
        out = m.regs[RDI]
        if ok:
            mem.write(out, 2, OK)
        else:
            mem.write(out, 2, LEG_ERR)
            for k in range(1, 14):
                mem.write(out + 8 * k, 8, 0xE000 + 0x10 * n + k)
        m.regs[RAX] = out

    def err_drop(self, m):
        mem = m.memory
        at = m.regs[RDI]
        tag = mem.read(at, 2)
        if tag == TEXT:
            cap, ptr, size = mem.read(at + 8, 8), mem.read(at + 16, 8), mem.read(at + 24, 8)
            text = mem.bytes_at(ptr, size).decode()
            require(self.live.pop(ptr, None) == cap, "dropped text owns its allocation")
            self.trace.append(("drop", text))
            return
        require(tag == LEG_ERR, "dropped error tag")
        n = mem.read(at + 8, 8) - 0xE001 >> 4
        for k in range(1, 14):
            require(mem.read(at + 8 * k, 8) == 0xE000 + 0x10 * n + k, "dropped leg error is a whole copy")
        self.trace.append(("drop", f"leg{n}"))

    def word_drop(self, m):
        require(m.memory.read(m.regs[RDI], 2) == WORD, "unused error word")

    def format(self, m):
        mem = m.memory
        template = m.regs[RSI]
        require(template in (TO_SPOT_TEMPLATE, FROM_SPOT_TEMPLATE), "format template")
        args = m.regs[RDX]
        value, fn = mem.read(args, 8), mem.read(args + 8, 8)
        require(fn == DISPLAY, "format displays an L1Error")
        require(mem.read(value, 2) == LEG_ERR, "formatted value is the leg error")
        n = mem.read(value + 8, 8) - 0xE001 >> 4
        for k in range(1, 14):
            require(mem.read(value + 8 * k, 8) == 0xE000 + 0x10 * n + k, "formatted error is a whole copy")
        prefix = "move_token to_spot: " if template == TO_SPOT_TEMPLATE else "move_token from_spot: "
        text = (prefix + f"leg{n}").encode()
        ptr = self.next_free
        self.next_free += (len(text) + 15) & ~15
        self.live[ptr] = len(text)
        mem.put_bytes(ptr, text)
        out = m.regs[RDI]
        mem.write(out, 8, len(text))
        mem.write(out + 8, 8, ptr)
        mem.write(out + 16, 8, len(text))
        self.trace.append(("format", prefix.strip()))

    # state -----------------------------------------------------------
    def build_vaults(self, mem, vault):
        kind, keys = vault["kind"], [address(n) for n in vault["keys"]]
        base = EX + 0xA18
        if kind == "ring":
            cap, head = vault["cap"], vault["head"]
            require(len(keys) <= cap, "ring fits")
            mem.write(base, 8, cap)
            mem.write(base + 8, 8, VAULTS)
            mem.write(base + 0x10, 8, head)
            mem.write(base + 0x18, 8, len(keys))
            for i, key in enumerate(keys):
                mem.put_bytes(VAULTS + 0xD0 * ((head + i) % cap), key)
            return
        mem.write(base, 8, MIN)
        if not keys:
            mem.write(base + 8, 8, 0)
            mem.write(base + 0x10, 8, 0)
            return
        # leaf node(s): keys at +0x7f0 stride 0x14, length u16 +0x8ce, edges +0x8d0
        if kind == "leaf":
            mem.put_bytes(NODES, bytes(0x930))
            for i, key in enumerate(keys):
                mem.put_bytes(NODES + 0x7F0 + 0x14 * i, key)
            mem.write(NODES + 0x8CE, 2, len(keys))
            mem.write(base + 8, 8, NODES)
            mem.write(base + 0x10, 8, 0)
            return
        # two levels: root holds the middle key, children the halves
        mid = len(keys) // 2
        parts = (keys[mid:mid + 1], keys[:mid], keys[mid + 1:])
        for j, part in enumerate(parts):
            node = NODES + 0x1000 * j
            mem.put_bytes(node, bytes(0x930))
            for i, key in enumerate(part):
                mem.put_bytes(node + 0x7F0 + 0x14 * i, key)
            mem.write(node + 0x8CE, 2, len(part))
        mem.write(NODES + 0x8D0, 8, NODES + 0x1000)
        mem.write(NODES + 0x8D8, 8, NODES + 0x2000)
        mem.write(base + 8, 8, NODES)
        mem.write(base + 0x10, 8, 1)

    def build_spot(self, mem, spot):
        base = EX + 0x3F0
        if spot is None:
            mem.write(base + 0x10, 8, 0)
            return
        mem.write(base + 8, 8, SPOT)
        mem.write(base + 0x10, 8, 1)
        mem.put_bytes(SPOT, bytes(0x70))
        mem.put_bytes(SPOT + 0x58, U if spot["mine"] else address(0x41))
        rows = spot["rows"]  # (token, total, hold), sorted
        if spot["kind"] == "ring":
            cap, head = spot["cap"], spot["head"]
            mem.write(SPOT, 8, cap)
            mem.write(SPOT + 8, 8, SPOT + 0x100)
            mem.write(SPOT + 0x10, 8, head)
            mem.write(SPOT + 0x18, 8, len(rows))
            for i, (token, total, hold) in enumerate(rows):
                at = SPOT + 0x100 + 32 * ((head + i) % cap)
                mem.write(at, 8, token)
                mem.write(at + 8, 8, total)
                mem.write(at + 16, 8, hold)
                mem.write(at + 24, 8, 0x5151)
            return
        mem.write(SPOT, 8, MIN)
        if spot["kind"] == "tree2":
            # two levels: root holds the middle row, children (edges +0x170) the halves
            mid = len(rows) // 2
            parts = (rows[mid:mid + 1], rows[:mid], rows[mid + 1:])
            for j, part in enumerate(parts):
                node = SPOT + 0x1000 * (j + 1)
                mem.put_bytes(node, bytes(0x180))
                for i, (token, total, hold) in enumerate(part):
                    mem.write(node + 8 + 8 * i, 8, token)
                    mem.write(node + 0x60 + 0x18 * i, 8, total)
                    mem.write(node + 0x68 + 0x18 * i, 8, hold)
                mem.write(node + 0x16A, 2, len(part))
            mem.write(SPOT + 0x1000 + 0x170, 8, SPOT + 0x2000)
            mem.write(SPOT + 0x1000 + 0x178, 8, SPOT + 0x3000)
            mem.write(SPOT + 8, 8, SPOT + 0x1000)
            mem.write(SPOT + 0x10, 8, 1)
            return
        node = SPOT + 0x1000
        mem.put_bytes(node, bytes(0x170))
        for i, (token, total, hold) in enumerate(rows):
            mem.write(node + 8 + 8 * i, 8, token)
            mem.write(node + 0x60 + 0x18 * i, 8, total)
            mem.write(node + 0x68 + 0x18 * i, 8, hold)
        mem.write(node + 0x16A, 2, len(rows))
        mem.write(SPOT + 8, 8, node if rows else 0)
        mem.write(SPOT + 0x10, 8, 0)

    def run(self, case):
        self.case, self.trace, self.live = case, [], {}
        self.next_free = ARENA
        m = self.m
        mem = m.memory
        mem.reset(USED)
        mem.put_bytes(EX, bytes(0x1000))
        mem.put_bytes(USER, U)
        mem.put_bytes(COUNTERS, bytes(0x40))
        mem.write(EX + 0xAB0, 8, case["count"])
        mem.write(COUNTERS + 0x38, 8, case["user_count"])
        mem.write(EX + 0x9E8, 8, 0x5EED1)
        mem.write(EX + 0x9F0, 8, 0x5EED2)
        dexes = case["dexes"]
        mem.write(EX + 0x7C8, 8, DEXES)
        mem.write(EX + 0x7D0, 8, len(dexes))
        for i, d in enumerate(dexes):
            rec = DEXES + STRIDE * i
            mem.put_bytes(rec, bytes(STRIDE))
            mem.write(rec + 0x58, 8, d["token"])
            mem.write(rec + 0x378, 8, MIN if d["limit"] is None else 7)
            mem.write(rec + 0x488, 8, 0x1234 if d["limit"] is None else d["limit"] & M64)
            mem.write(rec + 0x4A8, 8, d["tnd"] & M64)
            mem.write(rec + 0x509, 1, d["lev"])
        self.build_vaults(mem, case["vault"])
        self.build_spot(mem, case["spot"])
        frm, to, amount = case["from"], case["to"], case["amount"]
        args = {RDI: HEAP_BASE + 0x400, RSI: EX, RDX: USER, RCX: case["token"],
                R8: int(frm is not None), R9: 0 if frm is None else frm}
        stack = (int(to is not None), 0xBAD0 if to is None else to,
                 int(amount is not None), 0xBAD1 if amount is None else amount)
        out = HEAP_BASE + 0x400
        mem.put_bytes(out, bytes(0x70))
        counters = lambda: (mem.read(EX + 0xAB0, 8), mem.read(COUNTERS + 0x38, 8))  # noqa: E731
        try:
            got = m.run(ENTRY, args, stack)
        except X.Panicked:
            return ("panic",) + counters(), tuple(self.trace)
        require(got == out, "returns the out pointer")
        tag = mem.read(out, 2)
        if tag == OK:
            require(not self.live, "every allocation is released")
            result = ("ok", mem.read(out + 8, 8))
        else:
            require(tag == TEXT, "error tag 0x17d")
            cap, ptr, size = mem.read(out + 8, 8), mem.read(out + 16, 8), mem.read(out + 24, 8)
            require(self.live.pop(ptr, None) == cap and cap == size, "the error owns its text")
            require(not self.live, "every other allocation is released")
            result = ("err", mem.bytes_at(ptr, size).decode())
        return result + counters(), tuple(self.trace)


def model(case):
    """The reconstruction: (result + counters, trace)."""
    sat = lambda v: min(v + 1, M64)  # noqa: E731
    counts = (sat(case["count"]), sat(case["user_count"]))
    trace = []
    frm, to, amount, dexes, token = case["from"], case["to"], case["amount"], case["dexes"], case["token"]
    if frm == to:
        return ("ok", 0) + counts, ()
    if U in [address(n) for n in case["vault"]["keys"]]:
        return ("ok", 0) + counts, ()
    cap = None
    if to is not None:
        if to >= len(dexes):
            return ("panic",) + counts, (("panic", "clearinghouses.rs:11:29"),)
        d = dexes[to]
        if d["limit"] is not None:
            if d["limit"] < 0:
                return ("panic",) + counts, (("panic", "qtys/mod.rs:847:1"),)
            diff = d["limit"] - d["tnd"]
            if not -(1 << 63) <= diff < (1 << 63):
                diff = (1 << 63) - 1 if diff > 0 else -(1 << 63)
                trace.append(("report", "impl_ntl.rs:70:1"))
            cap = max(0, diff)
    if frm is not None:
        if frm >= len(dexes):
            return ("panic",) + counts, tuple(trace + [("panic", "clearinghouses.rs:11:29")])
        if dexes[frm]["token"] != token:
            trace.append(("drop", "token mismatch"))
            return ("ok", 0) + counts, tuple(trace)
        trace.append(("withdrawable", frm))
        avail = max(0, dexes[frm]["withdrawable"])
    else:
        spot = case["spot"]
        total = hold = 0
        if spot is not None and spot["mine"]:
            for t, tot, h in spot["rows"]:
                if t == token:
                    total, hold = tot, h
        if total < hold:
            trace.append(("report", "impl_wei.rs:6:1"))
            avail = 0
        else:
            avail = (total - hold) // 100
    moved = avail if cap is None else min(cap, avail)
    if amount is not None:
        moved = min(amount, moved)
    if moved == 0:
        return ("ok", 0) + counts, tuple(trace)
    legs = iter(case["legs"] + [True] * 3)
    n = 0
    if frm is not None:
        trace.append(("leg", frm, 1, moved))
        if not next(legs):
            trace += [("format", "move_token to_spot:"), ("drop", f"leg{n}")]
            return ("err", f"move_token to_spot: leg{n}") + counts, tuple(trace)
        n += 1
    if to is not None:
        if to >= len(dexes):
            raise AssertionError("checked above")
        if dexes[to]["token"] != token:
            return ("err", "token mismatch") + counts, tuple(trace)
        trace.append(("leg", to, 0, moved))
        if not next(legs):
            failed = n
            n += 1
            if frm is not None:
                trace.append(("leg", frm, 0, moved))
                if not next(legs):
                    trace.append(("drop", f"leg{n}"))
            trace += [("format", "move_token from_spot:"), ("drop", f"leg{failed}")]
            return ("err", f"move_token from_spot: leg{failed}") + counts, tuple(trace)
    return ("ok", moved) + counts, tuple(trace)


def dex(token=0, limit=None, tnd=0, lev=3, withdrawable=0):
    return {"token": token, "limit": limit, "tnd": tnd, "lev": lev, "withdrawable": withdrawable}


NO_VAULTS = {"kind": "ring", "cap": 0, "head": 0, "keys": []}


def base(**kw):
    case = {"count": 0, "user_count": 0, "token": 0, "from": None, "to": None, "amount": None,
            "dexes": [dex(), dex()], "vault": NO_VAULTS, "spot": None, "legs": []}
    case.update(kw)
    return case


def spot_rows(rows, kind="ring", cap=4, head=0, mine=True):
    return {"kind": kind, "cap": cap, "head": head, "rows": rows, "mine": mine}


def cases():
    big = (1 << 63) - 1
    # counters, including saturation, on the early exits
    for count, user_count in ((0, 0), (5, 9), (M64, 0), (0, M64), (M64 - 1, M64)):
        for frm, to in ((None, None), (1, 1), (0, 0)):
            yield base(count=count, user_count=user_count, **{"from": frm, "to": to})
    # vault map: ring (wrapped heads) and tree (empty, leaf, two levels); member or not
    for keys in ([], [0x40], [0x10, 0x40, 0x70], [0x10, 0x20, 0x30], [0x50, 0x60], [0x10, 0x30, 0x41, 0x50]):
        for cap, head in ((4, 0), (4, 1), (4, 3), (5, 4)):
            if len(keys) <= cap:
                vault = {"kind": "ring", "cap": cap, "head": head, "keys": keys}
                yield base(vault=vault, to=0, spot=spot_rows([(0, 10_000, 0)]), amount=7)
        for kind in ("leaf", "tree"):
            if kind == "tree" and len(keys) < 2:
                continue
            yield base(vault={"kind": kind, "keys": keys}, **{"from": 1, "to": None},
                       dexes=[dex(), dex(withdrawable=55)])
    many = [0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58]
    for kind in ("leaf", "tree"):
        yield base(vault={"kind": kind, "keys": many}, to=1, spot=spot_rows([(0, 500, 0)]))
        yield base(vault={"kind": kind, "keys": [k for k in many if k != 0x40]}, to=1, spot=spot_rows([(0, 500, 0)]))
    # destination limit (moh +0x378 present, +0x488) against total_net_deposit +0x4a8
    for limit, tnd in ((None, 0), (1000, 0), (1000, 400), (1000, 1000), (1000, 1500), (0, 0), (5, -10),
                       (big, -1), (big, -big), (0, -(1 << 63)), (-1, 0), (-(1 << 63), 0)):
        for avail in (0, 99, 700, 10 ** 12):
            yield base(to=0, dexes=[dex(limit=limit, tnd=tnd), dex()], spot=spot_rows([(0, avail * 100 + 37, 0)]))
    # perpetual source: withdrawable from the hook, its sign, the requested amount
    for w in (-5, 0, 1, 1000, big):
        for amount in (None, 0, 1, 999, M64):
            yield base(**{"from": 0, "to": None}, amount=amount, dexes=[dex(token=3, withdrawable=w), dex()],
                       token=3)
    # token mismatch on the source (dropped) and on the destination (returned)
    yield base(**{"from": 0}, token=3, dexes=[dex(token=4, withdrawable=10), dex(token=3)])
    yield base(**{"from": 0, "to": 1}, token=3, dexes=[dex(token=3, withdrawable=10), dex(token=4)])
    yield base(to=1, token=3, dexes=[dex(token=3), dex(token=4)], spot=spot_rows([(3, 1000, 0)]))
    yield base(to=1, token=3, dexes=[dex(token=3), dex(token=4)], spot=spot_rows([(3, 99, 0)]))
    # spot source: users map with no user, another user, rows in a ring or a tree
    for spot in (None, spot_rows([(0, 1000, 0)], mine=False), spot_rows([]), spot_rows([], kind="tree"),
                 spot_rows([(1, 1000, 0)]), spot_rows([(0, 1000, 0), (2, 5000, 0)], head=3),
                 spot_rows([(1, 1, 0), (2, 2, 0), (5, 3, 0), (9, 4, 0)], head=2),
                 spot_rows([(2, 12345, 45), (4, 9999, 0)], kind="tree"),
                 spot_rows([(1, 1, 0), (2, 220, 3), (3, 3, 0), (7, 1, 1)], kind="tree"),
                 spot_rows([(1, 7, 0), (2, 950, 50), (6, 8, 0)], kind="tree2"),
                 spot_rows([(1, 7, 0), (6, 8, 0), (8, 9, 0)], kind="tree2"),
                 spot_rows([(0, 4000, 0), (1, 7, 0), (6, 8, 0)], kind="tree2"),
                 spot_rows([(2, 100, 101)]), spot_rows([(2, 100, 101)], kind="tree"),
                 spot_rows([(2, 200, 100)]), spot_rows([(2, 199, 100)]), spot_rows([(2, M64, 0)])):
        for token in (0, 2):
            for amount in (None, 3):
                yield base(to=1, token=token, amount=amount, spot=spot,
                           dexes=[dex(token=token), dex(token=token)])
    # both legs, failures of each leg and of the undo
    for legs in ([], [False], [True, False], [True, False, False], [True, True]):
        yield base(**{"from": 0, "to": 1}, legs=legs, dexes=[dex(withdrawable=77), dex(limit=50, tnd=10)])
        yield base(**{"from": 1, "to": 0}, legs=legs, dexes=[dex(), dex(withdrawable=5)], amount=4)
        yield base(**{"from": 0}, legs=legs, dexes=[dex(withdrawable=77), dex()])
        yield base(to=0, legs=legs, spot=spot_rows([(0, 900, 0)]))
    # out-of-range DEX indexes
    for frm, to in ((2, None), (None, 2), (2, 0), (0, 2), (1 << 63, None), (None, 3), (2, 3)):
        yield base(**{"from": frm, "to": to}, dexes=[dex(withdrawable=9, limit=-1), dex()],
                   spot=spot_rows([(0, 900, 0)]))
    yield base(**{"from": 0, "to": 1}, dexes=[dex(withdrawable=9), dex(limit=-1)])
    # many DEXes, every ordered pair
    six = [dex(token=0, limit=None if i % 2 else 100 * i, tnd=30 * i, lev=i, withdrawable=40 * i - 30)
           for i in range(4)]
    for frm, to in itertools.product((None, 0, 1, 2, 3), repeat=2):
        yield base(**{"from": frm, "to": to}, dexes=six, spot=spot_rows([(0, 5_000, 1_000)]))


# One-byte changes to the target; each must change an interpreted result or stop the run.
MUTANTS = (
    ("counter offset +0xab0", 0x2A83F17, 0xB8),
    ("user counter offset +0x38", 0x2A83F6F, 0x30),
    ("from == to early exit", 0x2A83F88, 0x74),
    ("ring vault found test", 0x2A840B7, 0x74),
    ("tree vault equal exit", 0x2A84073, 0x74),
    ("destination limit presence", 0x2A84145, 0x84),
    ("destination limit offset +0x488", 0x2A841FF, 0x80),
    ("total_net_deposit offset +0x4a8", 0x2A8420F, 0xB0),
    ("source token offset +0x58", 0x2A84196, 0x50),
    ("withdrawable third argument", 0x2A841DB, 0x05),
    ("spot hold minus total test", 0x2A843B0, 0x76),
    ("division by 100 shift", 0x2A843E0, 0x03),
    ("limit only when present", 0x2A843F6, 0x45),
    ("requested amount ceiling", 0x2A84405, 0x42),
    ("zero amount exit", 0x2A84411, 0x85),
    ("to_spot leg flag", 0x2A84468, 0x00),
    ("from_spot leg success test", 0x2A84510, 0x84),
    ("undo source presence", 0x2A83E55, 0x84),
    ("destination token offset", 0x2A844DE, 0x50),
)


def mutants(image, base_rows):
    lines = []
    for name, va, byte in MUTANTS:
        require(image.blob[image.offset(va)] != byte, f"mutant {name} changes a byte")
        run = Run(image, {va: byte})
        run.m.step_limit = X.MUTANT_STEP_LIMIT
        caught = 0
        for case, want in base_rows:
            try:
                got = run.run(case)
            except (X.Halt, SystemExit, X.EvidenceError):
                caught += 1
                continue
            caught += got != want
        require(caught > 0, f"mutant {name} at {va:#x} was not detected")
        lines.append(f"mutant {va:#x}={byte:#04x} {name}: detected in {caught} cases")
    return lines


def main():
    image = X.load_image()
    for va in (ENTRY, RING_FIND, SPOT_USER, TOKEN_FIND, UNDO):
        image.exact_fde(va)
    rel = image.relative()
    for slot, target in ((WITHDRAWABLE, 0x447C3B0), (REPORT, 0x4524E40), (DISPLAY_SLOT, DISPLAY)):
        require(rel.get(slot) == target, f"slot {slot:#x} relocates to {target:#x}")
    for loc, text in LOCATIONS.items():
        path, line, col = image.location(loc, rel)
        require(f"{path}:{line}:{col}".endswith(text), f"location {loc:#x} is {text}")
    run = Run(image)
    rows = []
    for case in cases():
        got = run.run(case)
        want = model(case)
        require(got == want, f"case {case}: interpreted {got} != model {want}")
        rows.append((case, got))
    seen = run.m.seen
    kinds = {}
    for _, (result, _trace) in rows:
        kinds[result[0]] = kinds.get(result[0], 0) + 1
    lines = [
        "target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        f"cases {len(rows)} all equal model()",
        "results " + " ".join(f"{k} {v}" for k, v in sorted(kinds.items())),
        f"moved nonzero {sum(1 for _, g in rows if g[0][0] == 'ok' and g[0][1])}",
        f"legs {sum(1 for _, g in rows for t in g[1] if t[0] == 'leg')}",
        f"reports {sum(1 for _, g in rows for t in g[1] if t[0] == 'report')}",
        f"distinct instructions reached {len(seen)}",
    ]
    body = [r.va for r in X.decode_range(image, ENTRY, 0x2A8498E)]
    lines.append(f"0x2a83ef0 instructions reached {sum(1 for va in body if va in seen)} of {len(body)}")
    for va in (0x2A840AF, 0x2A84051, 0x2A840BE, 0x2A841DF, 0x2A842FE, 0x2A8439A, 0x2A843BE, 0x2A847C6,
               0x2A84385, 0x2A8447D, 0x2A84500, 0x2A8456E, 0x2A8461F, 0x2A846BE, 0x2A846F6, 0x2A847FA,
               0x2A84865, 0x2A83E70):
        lines.append(f"reached {va:#x} {va in seen}")
    if "--no-mutants" not in sys.argv:
        lines += mutants(image, rows)
    print("\n".join(lines))
    if "--write" in sys.argv:
        with open(HERE / "vectors.tsv", "w") as f:
            f.write("from\tto\tamount\ttoken\tvault\tdexes\tspot\tlegs\tcounters\tresult\tafter\ttrace\n")
            opt = lambda v: "-" if v is None else str(v)  # noqa: E731
            for case, (result, trace) in rows:
                spot = case["spot"]
                spot_cell = "-"
                if spot is not None and spot["mine"]:
                    spot_cell = ",".join(f"{t}:{a}:{b}" for t, a, b in spot["rows"]) or "="
                f.write("\t".join([
                    opt(case["from"]), opt(case["to"]), opt(case["amount"]), str(case["token"]),
                    "1" if U in [address(n) for n in case["vault"]["keys"]] else "0",
                    ";".join(f"{d['token']}:{opt(d['limit'])}:{d['tnd']}:{d['withdrawable']}"
                             for d in case["dexes"]),
                    spot_cell,
                    "".join("1" if o else "0" for o in case["legs"]) or "-",
                    f"{case['count']}:{case['user_count']}",
                    ":".join(str(v) for v in result[:-2]),
                    f"{result[-2]}:{result[-1]}",
                    ";".join(":".join(str(v) for v in t) for t in trace) or "-",
                ]) + "\n")


if __name__ == "__main__":
    main()
