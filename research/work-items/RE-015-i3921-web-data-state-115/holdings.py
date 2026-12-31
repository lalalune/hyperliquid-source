#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: webData2 of node #115 for users with positions, open orders and spot balances.

The reader 0x2b7d0a0 runs whole on modelled state, as in web_data2.py. The account, the margin
tables, the marks, the reserved margin, the tokens and the balances are laid out in memory, and
0x2b91f90, 0x3beb980, 0x2c7fd80, 0x2f063f0, 0x446bdd0 and 0x296a390 read them. One call is
replaced: 0x2c6f300, which collects the orders of the user, returns prepared rows.

    python3 -B holdings.py            # recompute and compare with holdings.jsonl and holdings.txt
    python3 -B holdings.py --write    # regenerate both
"""
import json
import random
import struct
import sys

import web_data2 as W2

V, X, R, require = W2.V, W2.X, W2.R, W2.require
H = X.HEAP_BASE
MARKS, ROWS, TABLES, TIERS, BUILTIN, RESERVED, TOKENS, NAMES, BALANCES, HELD = (
    H + 0x60000 + 0x2000 * i for i in range(10))
COLLECT = 0x2C6F300
BUILTIN_CELLS, BUILTIN_ONCE = 0x64FB8F0, 0x64FD8F0      # 50 margin tables and their Once
CAP_AT = 0x509                                          # DEX: leverage limit of a withdrawal
ALL = (1 << 64) - 1
_decode = X.decode


def decode(read, va):
    """movlpd/movhpd from memory (66 0f 12, 66 0f 16) move the bytes that movlps/movhps move."""
    op = read(va, 4)
    if op[0] == 0x66 and op[1] == 0x0F and op[2] in (0x12, 0x16) and op[3] < 0xC0:
        return _decode(read, va + 1)
    return _decode(read, va)


X.decode = decode


class Run(W2.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        for table in (self.m.calls, self.m.slots):      # web_data2.py replaces it, here it runs
            table.pop(W2.TAKE)
        self.m.real = self.m.real | {W2.TAKE}

    def holdings(self, c):
        mem = self.m.memory
        marks, held = [m[3] for m in c["markets"]], c["positions"]
        mem.put_bytes(MARKS, b"".join((b"\0" * 0x20 + struct.pack("<Q", m)).ljust(0x60, b"\0") for m in marks))
        mem.put_bytes(V.DEXS + 0x148, struct.pack("<3Q", len(marks), MARKS, len(marks)))
        mem.put_bytes(V.DEXS + CAP_AT, bytes([c["cap"]]))
        holder = bytes.fromhex(c["user"])
        if holder == b"\xff" * 20:                      # no account
            return
        self.account(c["cash"])

        def find(m):
            require(m.regs[X.RDI] == V.DEXS + 0x60, "the accounts of the DEX")
            m.regs[X.RAX] = W2.ACCOUNT if m.memory.bytes_at(m.regs[X.RSI], 20) == holder else 0
        self.m.calls[W2.FIND_ACCOUNT] = self.m.slots[W2.FIND_ACCOUNT] = find
        cap, head = max(len(held), 1), c["head"]        # a ring of 0x48-byte rows
        mem.put_bytes(ROWS, b"\0" * 0x48 * cap)
        for i, (asset, isolated, leverage, raw, size, *funding, entry, table) in enumerate(held):
            mem.put_bytes(ROWS + 0x48 * ((head + i) % cap), struct.pack(
                "<QIIqqqqqQI4x", asset, isolated, leverage, raw, size, *funding, entry, table))
        mem.put_bytes(W2.ACCOUNT, struct.pack("<4Q", cap, ROWS, head, len(held)))
        rows = b""
        for k, (table, tiers) in enumerate(c["tables"]):  # 0x48-byte rows, 0x28-byte tiers
            at = TIERS + 0x200 * k
            mem.put_bytes(at, b"".join(struct.pack("<QQQQB7x", lo, 0, 0, off, top) for lo, top, off in tiers))
            rows += struct.pack("<I4x3Q4QQ", table, 0, 1, 0, len(tiers), at, 0, len(tiers), 0)
        mem.put_bytes(TABLES, rows)
        mem.put_bytes(V.DEXS + 0x30, struct.pack("<4Q", len(c["tables"]), TABLES, 0, len(c["tables"])))
        cells, off = mem.locate(BUILTIN_CELLS, 8)
        cells[off + BUILTIN_ONCE - BUILTIN_CELLS:off + BUILTIN_ONCE - BUILTIN_CELLS + 4] = b"\0" * 4
        for table in range(1, 50):                      # RE-007-node115-margin-resolver
            at = BUILTIN + 0x28 * table
            mem.put_bytes(at, struct.pack("<QQQQB7x", 0, 0, 0, 0, table))
            cells[off + 0x20 * table:off + 0x20 * table + 0x20] = struct.pack("<4Q", 1, at, 0, 1)
        if c["reserved"]:                               # DEX +0xa8, one dense 0x70-byte row
            mem.put_bytes(RESERVED, (b"\0" * 0x48 + struct.pack("<Q", c["reserved"])).ljust(0x70, b"\0"))
            mem.put_bytes(RESERVED + 0x58, holder)
            mem.write(V.DEXS + 0xA8 + 8, 8, RESERVED)
            mem.write(V.DEXS + 0xA8 + 0x10, 8, 1)

    def spot(self, tokens, balances, holder=V.USER):
        mem = self.m.memory
        for i, (name, decimals) in enumerate(tokens):   # 0x158-byte rows
            text = name.encode()
            mem.put_bytes(NAMES + 0x40 * i, text)
            row = bytearray(0x158)
            row[0x30:0x48] = struct.pack("<3Q", len(text), NAMES + 0x40 * i, len(text))
            row[0x49] = decimals
            mem.put_bytes(TOKENS + 0x158 * i, bytes(row))
        mem.put_bytes(V.EXCH + 0x90 + 0x18, struct.pack("<3Q", len(tokens), TOKENS if tokens else 8, len(tokens)))
        if balances:                                    # exchange +0x3f0, one dense 0x70-byte row
            mem.put_bytes(BALANCES, b"".join(struct.pack("<4Q", *row) for row in balances))
            mem.put_bytes(HELD, struct.pack("<4Q", len(balances), BALANCES, 0, len(balances)).ljust(0x70, b"\0"))
            mem.put_bytes(HELD + 0x58, holder)
            mem.write(V.EXCH + 0x3F0 + 8, 8, HELD)
            mem.write(V.EXCH + 0x3F0 + 0x10, 8, 1)

    def orders(self, rows, user):
        """0x2c6f300(out, exchange, DEX 0, user, no limit) returns `rows`, the latest first."""
        self.collected, self.user = 0, user

        def collect(m):
            regs = m.regs
            require((regs[X.RSI], regs[X.RDX], regs[X.R8]) == (V.EXCH, 0, ALL), "arguments of the collector")
            require(m.memory.bytes_at(regs[X.RCX], 20) == self.user, "the user of the request")
            out = regs[X.RDI]
            R.frontend_open_orders(R.Builder(self.m, self.heap), out, [
                (coin.encode(), side, px, sz, oid, time, b"N/A", 0, 0.0, [], 0, reduce_only, b"Limit", orig, tif,
                 bytes.fromhex(cloid) if cloid else None)
                for coin, side, px, sz, oid, time, reduce_only, orig, tif, cloid in rows])
            self.collected += 1
            m.regs[X.RAX] = out
        self.m.calls[COLLECT] = self.m.slots[COLLECT] = collect
        self.m.real = self.m.real - {COLLECT}


BASE = dict(markets=[], tables=[], cash=0, reserved=0, cap=5, positions=[], head=0, tokens=[], balances=[], orders=[],
            user=V.USER.hex())
MARKETS = [("BTC", 5, 50, 1_000), ("ETH", 4, 51, 300_050), ("A\"B", 2, 20, 10_500), ("XYZ", 0, 52, 2_500_000)]
BUILT_IN = [(name, decimals, table, mark) for (name, decimals, _, mark), table in zip(MARKETS, (40, 25, 20, 3))]
TABLES_OF = [(50, [(0, 40, 0)]), (51, [(0, 25, 0), (100_000_000, 10, 3_000_000)]),
             (52, [(0, 20, 0), (50_000_000, 10, 1_250_000), (400_000_000, 3, 47_916_666)])]
MAX_LEVERAGE = {50: 40, 51: 25, 52: 20}                # a built-in table has the leverage of its ID
TOKEN_ROWS = [("USDC", 8), ("PURR", 5), ("HYPE", 8), ("ZERO", 0)]


def position(asset, size, entry, isolated=0, leverage=5, raw=0, funding=(0, 0, 0), markets=MARKETS):
    return [asset, isolated, leverage, raw, size, *funding, entry, markets[asset][2]]


def drawn(rng, markets, tables):
    """A random account: up to four positions, cash of either sign, reserved margin and spot balances."""
    held = []
    for asset in sorted(rng.sample(range(4), rng.randint(1, 4))):
        mark, table = markets[asset][3], markets[asset][2]
        value = int(10 ** rng.uniform(5, 9.3))
        size = max(1, value // mark) * rng.choice((1, -1))
        entry = max(1, int(abs(size) * mark * rng.uniform(0.5, 1.6)))
        isolated, leverage = rng.randint(0, 1), rng.randint(1, MAX_LEVERAGE.get(table, table))
        raw = 0
        if isolated:
            raw = -(1 if size > 0 else -1) * entry + int(entry / leverage * rng.uniform(1, 2))
        funding = [rng.randint(-10 ** 7, 10 ** 7) for _ in range(3)]
        held.append(position(asset, size, entry, isolated, leverage, raw, funding, markets))
    balances = [[token, total, rng.randint(0, total), rng.randint(0, 10 ** 12)]
                for token in range(4) if rng.random() < 0.4 for total in [int(10 ** rng.uniform(0, 14))]]
    return dict(markets=markets, tables=tables, cash=rng.randint(-10 ** 8, 3 * 10 ** 9), cap=rng.randint(1, 20),
                reserved=rng.choice((0, rng.randint(1, 10 ** 8))), positions=held, head=rng.randrange(len(held)),
                tokens=TOKEN_ROWS, balances=balances)


def order(i, **kw):
    row = dict(coin="BTC", side=i % 2, px=64000.5 + i, sz=0.25, oid=900 - i, time=1_700_000_000_000 - i,
               reduce_only=0, orig=0.5, tif=i % 5, cloid=None)
    return list({**row, **kw}.values())


def cases():
    both = dict(markets=MARKETS, tables=TABLES_OF)
    out = [
        ("cross long and short", {**both, "cash": 190_000_000, "reserved": 3_000_000, "positions": [
            position(2, 1003, 10_000_000, leverage=7), position(3, -60, 160_000_000, 0, 10, 0, (5_000_001, -2, 0))]}),
        ("cross and isolated", {**both, "cash": 1_000_000, "reserved": 250_000, "positions": [
            position(2, -3, 70_000, leverage=3, funding=(0, 0, -1)),
            position(3, 40, 91_000_007, 1, 3, -60_000_000)]}),
        ("a position of size 0", {**both, "cash": 5_000_000, "positions": [
            position(0, 0, 0), position(1, 100, 30_000_000), position(3, 0, 0, 1)]}),
        ("only a position of size 0", {**both, "cash": 5_000_000, "positions": [position(0, 0, 0)]}),
        ("built-in margin table", {**both, "cash": 40_000_000, "positions": [position(2, -20_000, 200_000_000, leverage=20)]}),
        ("entry value 0", {**both, "cash": 40_000_000, "positions": [position(2, 500, 0)]}),
        ("position worth less than its loss", {**both, "cash": 1, "positions": [position(1, -1_000, 1_000_000)]}),
        ("reserved margin above the balance", {**both, "cash": 1_000_000, "reserved": 2_000_000}),
        ("spot balances", {"tokens": TOKEN_ROWS, "balances": [
            [0, 1, 0, 0], [1, 12_345_678, 5_000, 987_654_321], [2, 10 ** 16 + 1, 10 ** 16, 1], [3, 7, 7, 0]]}),
        ("spot rows without total and hold", {"tokens": TOKEN_ROWS, "balances": [
            [0, 0, 0, 5], [1, 0, 3, 0], [2, 0, 0, 0]]}),
        ("only an empty spot row", {"tokens": TOKEN_ROWS, "balances": [[2, 0, 0, 9]]}),
        ("one order", {"orders": [order(0, cloid="00112233445566778899aabbccddeeff", reduce_only=1)]}),
        ("three orders", {"orders": [order(i, coin=MARKETS[i][0]) for i in range(3)]}),
        ("101 orders of the all-ones user", {"user": "ff" * 20, "orders": [order(i) for i in range(101)]}),
    ]
    rng = random.Random(3921)
    out += [(f"drawn {i}", drawn(rng, *((BUILT_IN, []) if i % 2 else (MARKETS, TABLES_OF)))) for i in range(48)]
    for user in (V.ZERO, V.W.SPECIAL_USER):             # replaced: the reply has none of this
        out.append((f"replaced user {user.hex()[:8]}", {
            "user": user.hex(), "markets": BUILT_IN, "cash": 190_000_000, "reserved": 3_000_000, "tokens": TOKEN_ROWS,
            "positions": [position(2, 1003, 10_000_000, leverage=7, markets=BUILT_IN)],
            "balances": [[1, 12_345_678, 5_000, 987_654_321]]}))
    return [(name, {**BASE, **c}) for name, c in out]


def one(img, c, patches=None, dexs=1):
    run = Run(img, patches)
    user = bytes.fromhex(c["user"])
    run.state(V.case(row=None, user=user))
    run.dex([(m[0].encode(), m[2], m[1]) for m in c["markets"]], [])
    run.holdings(c)
    run.spot(c["tokens"], c["balances"], user)
    replaced = user in (V.ZERO, V.W.SPECIAL_USER)
    run.orders(c["orders"], V.OTHER if replaced else user)
    run.fill_cell(user)
    mem = run.m.memory
    if dexs > 1:                                        # rows that cannot be read as a DEX
        mem.put_bytes(V.DEXS + 0x510, b"\xE7" * 0x510 * (dexs - 1))
        mem.write(V.EXCH + 0x1340, 8, dexs)
    mem.put_bytes(W2.VALUE, b"\0" * 0x248)
    run.m.run(W2.READER, {X.RDI: W2.VALUE, X.RSI: V.EXCH, X.RDX: V.USER_AT})
    require(run.collected == 1 and W2.TAKE in run.m.seen, "orders collected once and cut")
    if not replaced and any(row[4] for row in c["positions"]):
        require({0x2C7FD80, 0x2F063F0, 0x3BEB980, 0x446BDD0} <= run.m.seen, "position code reached")
    run.heap.live[W2.VALUE] = 0x248
    return V.W.reply(run, W2.REPLY_TAG, struct.pack("<Q", W2.VALUE))


CONTROLS = [
    ("marginSummary without isolated positions", {0x2B92013: 0}),
    ("withdrawable with another requirement", {0x446BE35: 1}),
    ("liquidationPx with another requirement", {0x2F06635: 1}),
    ("weiDecimals +0x49 -> +0x48", {0x2F0E66D: 0x48}),
    ("limit of listed users 100 -> 101", {0x2B7DDE3: 101}),
]


def main():
    img = X.load_image()
    off = img.offset(V.SPECIAL)
    V.W.SPECIAL_USER = bytes(img.blob[off:off + 20])
    drafts = cases()
    replies = [one(img, c) for _, c in drafts]
    require(all(status == 200 for status, _ in replies), "status")
    require(all(one(img, c, dexs=3) == reply for (_, c), reply in zip(drafts, replies)), "replies with three DEXes")
    rows = [json.dumps({"name": name, **c, "body": body}, separators=(",", ":"), sort_keys=True)
            for (name, c), (_, body) in zip(drafts, replies)]
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    for label, patches in CONTROLS:
        changed = failed = 0
        for (_, c), reply in list(zip(drafts, replies))[:14]:
            try:
                changed += one(img, c, patches) != reply
            except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked):
                failed += 1
        require(changed and not failed, f"control {label}: {changed} changed, {failed} failed")
        lines.append(f"control {label}: {changed} of 14 replies change")
    lines.append(f"{len(rows)} vectors, {sum(len(c['positions']) for _, c in drafts)} positions, "
                 f"{sum(len(c['balances']) for _, c in drafts)} spot balances")
    lines.append(f"{len(rows)} equal replies with two more DEX rows filled with 0xe7")
    files = {"holdings.jsonl": "\n".join(rows) + "\n", "holdings.txt": "\n".join(lines) + "\n"}
    for name, got in files.items():
        if "--write" in sys.argv[1:]:
            (V.HERE / name).write_text(got)
        require((V.HERE / name).read_text() == got, f"{name} differs")
    print("\n".join(lines))
    print("holdings: ok")


if __name__ == "__main__":
    main()
