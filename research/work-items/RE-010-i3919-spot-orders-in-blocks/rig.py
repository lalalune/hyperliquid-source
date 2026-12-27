"""Limit orders on spot pairs, on the bytes of node #115.

Extends the world of RE-010-i3919-builder-fees-in-blocks with the spot state that
RE-010-node115-spot-whole-call located, and calls whole functions one after another on the same
Exchange in memory:

  order <user> <row>..              0x2c168e0, the entry of the order action
  cancel <user> <pair> <oid>        0x2c31ae0, one cancel
  fund <user> <token> <amount>      write a spot balance
  rates <user> <taker> <maker> <level> <factor>   the selected spot fees of a user
  freeze <user> <token>             write a frozen user of a token
  halt <0|1>                        write the byte of token 0 in the quote table
  off <0|1>                         write the byte that turns the spot market off
  restrict <user>                   write a restricted user
  open <pair>..                     write the table of the pairs that take orders
  seed                              0x2d1d600, the step of a block that seeds pairs with orders
  height <n>                        the block count that ends a post-only period
  band <fraction>                   the price band
  terms, refer, sub                 as in the older rig

A row is `<asset>:<side>,<price>,<size>,<tif>[,r][,c<n>]`: side 0 buys, tif 0 is ALO, 1 IOC and 2 GTC,
r is reduce-only and c<n> a client ID. Price and size are the numbers of the request, with 8 decimals.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "builder_fees_115", HERE.parent / "RE-010-i3919-builder-fees-in-blocks/rig.py")
older = importlib.util.module_from_spec(spec)
spec.loader.exec_module(older)
base, x, USERS, LIMIT = older.base, older.x, older.USERS, older.LIMIT
require, name, load, HASH = older.require, older.name, older.load, older.HASH

ORDER, CANCEL, SEED = 0x2C168E0, 0x2C31AE0, 0x2D1D600
SPOT_BOOKS = 0x3AD8
# (size decimals, wei decimals, deployer, deployer share of 100,000)
TOKENS = [("USDC", 8, 8, None, 0), ("PURR", 2, 8, None, 0), ("JEFF", 0, 5, "K", 40_000)]
PAIRS = [(1, 0), (2, 0)]
# The price that the registration of a pair writes to its new book.
PRICES = [50_000, 200_000_000]
SUPPLY = 10**18
SPOT_RATES = (0.0007, 0.0004)


def row(text):
    asset, rest = text.split(":")
    side, px, size, tif, *more = rest.split(",")
    out = bytearray(56)
    out[0], out[9] = int(tif), 2
    out[16:24], out[24:32] = int(px).to_bytes(8, "little"), int(size).to_bytes(8, "little")
    out[32:36] = int(asset).to_bytes(4, "little")
    for word in more:
        if word == "r":
            out[54] = 1
        else:
            out[36], out[37:53] = 1, int(word[1:]).to_bytes(16, "big")
    out[53] = int(side == "0")
    return bytes(out)


class World(older.World):
    def open(self, users, usdc, chain):
        self.start(users, 0, chain)
        self.step_limit = 20_000_000
        S, put, m = self.S, self.words, self.memory
        # No special token and no staking: they are read for priority orders only.
        put(S + 0x80, 0, 0)
        # Without a price here, the price of a token follows from its decimals or its pair.
        self.ring(S + 0x318)
        put(self.F + 0x78, *map(x.to_bits, SPOT_RATES))
        pairs = self.new(32 * len(PAIRS), b"".join(struct.pack("<4Q", b, q, 0, 0) for b, q in PAIRS))
        self.tokens = self.zero(0x158 * len(TOKENS))
        for i, (label, lots, wei, deployer, share) in enumerate(TOKENS):
            at = self.tokens + 0x158 * i
            put(at + 0x30, len(label), self.new(len(label), label.encode()), len(label))
            m.put_bytes(at + 0x48, bytes((lots, wei)))
            listed = [p for p, (b, _) in enumerate(PAIRS) if b == i]
            put(at + 0x50, len(listed), self.new(8 * len(listed) + 8, struct.pack("<%dQ" % len(listed), *listed)),
                len(listed))
            put(at + 0x118, share)
            if deployer:
                m.put_bytes(at + 0x142, b"\1" + USERS[deployer])
        put(S + 0x90, len(PAIRS), pairs, len(PAIRS), len(TOKENS), self.tokens, len(TOKENS))
        self.quotes = self.zero(16)
        put(S + 0x378, 1, self.quotes, 0, 1)
        supply = self.new(16 * len(TOKENS), b"".join(struct.pack("<2Q", i, SUPPLY) for i in range(len(TOKENS))))
        put(S + 0x590, len(TOKENS), supply, 0, len(TOKENS))
        self.ring(S + 0x550)
        self.accounts = {}
        for u in users:
            self.accounts[u] = {0: [usdc, 0, 0], 1: [10**14, 0, 0], 2: [10**11, 0, 0]}
        rows = []
        for u in users:
            at = self.zero(32 * 4)
            self.live[at] = 32 * 4
            for i, (token, words) in enumerate(self.accounts[u].items()):
                put(at + 32 * i, token, *words)
            r = bytearray(0x70)
            r[:0x20] = struct.pack("<4Q", 4, at, 0, len(self.accounts[u]))
            r[0x20:0x40] = struct.pack("<4Q", 0, 8, 0, 0)
            r[0x58:0x6C] = USERS[u]
            rows.append(bytes(r))
        self.add_index(S + 0x3F0, rows, 0x70, 0x58)
        # An admitted action has made the row of its user. The byte at +0x45 has no class yet.
        rows = []
        for u in users:
            r = bytearray(0x60)
            r[0x45], r[0x48:0x5C] = 2, USERS[u]
            rows.append(bytes(r))
        self.add_index(S + 0x968, rows, 0x60, 0x48)
        self.books = self.zero(0x120 * len(PAIRS))
        for i in range(len(PAIRS)):
            b = self.books + 0x120 * i
            self.index_map(b, False)
            self.index_map(b + 0x38)
            put(b + 0x80, 0, 8, 0, 0, 0)
            for off in (0xA8, 0xC8, 0xE8):
                self.ring(b + off)
            put(b + 0x108, PRICES[i], i)
        put(S + SPOT_BOOKS, len(PAIRS), self.books, len(PAIRS))
        self.open_pairs(range(len(PAIRS)))

    def open_pairs(self, pairs):
        """The rows of the pairs at +0x3fc8 (40 bytes: pair, None, last word), without seeded orders."""
        rows = b"".join(struct.pack("<5Q", p, LIMIT, 0, 0, 0) for p in pairs)
        self.words(self.S + 0x3FC8, len(pairs) + 1, self.new(len(rows) + 40, rows), 0, len(pairs))

    def balance(self, user, token):
        for a in self.index_rows(self.S + 0x3F0, 0x70):
            if self.b(a + 0x58, 20) == USERS[user]:
                for r in self.ring_rows(a, 32):
                    if self.q(r) == token:
                        return r
        raise ValueError("no such balance")

    def replies(self, out):
        tag = self.u(out, 1)
        if tag == 0xF:
            return "error %#x" % self.u(out + 0x10, 2)
        require(tag == 0, "an answer of an order")
        ptr, n = self.q(out + 0x10), self.q(out + 0x18)
        return "; ".join(self.reply(self._decode_batch_item(ptr + 0x70 * i)) for i in range(n))

    def _decode_batch_item(self, at):
        # The minimum value names the quote token where other errors of a book have a number.
        if self.u(at, 2) == 0xC8 and not self.q(at + 8) >> 63:
            text = self.b(self.q(at + 16), self.q(at + 24))
            require(text == b"USDC", "the quote token of a minimum")
            return {"ok": False, "status": "0xc8", "reason": 1}
        return super()._decode_batch_item(at)

    def reply(self, item):
        text = super().reply(item)
        return text + ("/%s" % item["cloid"][-2:] if item.get("cloid") else "")

    def transact(self, line):
        kind, *f = line.split()
        before = len(self.logs)
        S, put = self.S, self.words
        head = "ok"
        if kind == "order":
            raw = b"".join(map(row, f[1:]))
            buf = self.new(len(raw), raw)
            self.live[buf] = len(raw)
            req, out = self.zero(0x58), self.zero(0x80)
            put(req, len(f) - 1, buf, len(f) - 1, LIMIT)
            self.call(ORDER, (out, S, self.new(20, USERS[f[0]]), req))
            head = self.replies(out)
        elif kind == "cancel":
            out = self.zero(0x70)
            self.call(CANCEL, (out, S, int(f[1]), int(f[2]), self.new(20, USERS[f[0]]), 2))
            head = "cancel %#x" % self.u(out, 2)
        elif kind == "fund":
            put(self.balance(f[0], int(f[1])) + 8, int(f[2]))
        elif kind == "rates":
            rows = [a for a in self.index_rows(self.F + 0xB0, 0x100) if self.b(a + 0xE8, 20) == USERS[f[0]]]
            if not rows:
                # An approval of nothing makes the row.
                self.call(older.APPROVE, (self.zero(0x70), self.F, self.new(20, USERS[f[0]]),
                                          self.new(20, USERS["O"]), 0))
            taker, maker, level, factor = map(float, f[1:])
            at = self.fee_row(f[0])
            self.memory.put_bytes(at, struct.pack("<Q5d", 1, 0.00045, 0.00015, taker, maker, level) + bytes(0x48))
            self.memory.put_bytes(at + 0x78, struct.pack("<d", factor))
        elif kind == "freeze":
            node = self.zero(0x100)
            self.memory.put_bytes(node + 8, USERS[f[0]])
            self.memory.write(node + 0xE6, 2, 1)
            put(self.tokens + 0x158 * int(f[1]) + 0x10, 1, node, 0, 1)
        elif kind == "halt":
            put(self.quotes, 0, int(f[0]))
        elif kind == "off":
            self.memory.write(S + 0x42AC, 1, int(f[0]))
        elif kind == "restrict":
            node = self.zero(0x100)
            self.memory.put_bytes(node + 8, USERS[f[0]])
            self.memory.write(node + 0xE6, 2, 1)
            put(S + 0xB78, node, 0, 1)
        elif kind == "height":
            put(S + 0x28, int(f[0]))
        elif kind == "band":
            put(S + 0x4220, x.to_bits(float(f[0])))
        elif kind == "open":
            self.open_pairs(sorted(map(int, f)))
        elif kind == "seed":
            vec = self.zero(24)
            put(vec, 0, 8, 0)
            self.call(SEED, (S + 0x3FC8, S + SPOT_BOOKS, S, vec, 1))
            head = "events %d" % self.q(vec + 16)
        else:
            return super().transact(line)
        require(len(self.logs) == before, "unexpected overflow diagnostic")
        return [head] + self.state()

    def book_lines(self, pair):
        self.B, perp = self.books + 0x120 * pair, self.B
        s = self.snapshot()
        self.B = perp
        out = ["last %d %d" % (pair, s["book"]["last_trade_px"])] if s["book"]["last_trade_px"] else []
        for level in s["levels"]:
            for o in level["orders"]:
                out.append("rest %d %d %s %d %d %d %d %d%s" % (
                    pair, o["oid"], o["user"], level["side"], level["px"], o["sz"], o["orig_sz"], o["tif"],
                    " c" + o["cloid"][-2:] if o["cloid"] else ""))
        return out

    def state(self):
        S = self.S
        require(not self.ring_rows(S + 0x318, 16), "a price at +0x318")
        out = ["next %d count %d/%d" % (self.q(S + 0x38), self.q(S + 0xB68), self.q(S + 0xB60))]
        for pair in range(len(PAIRS)):
            out += self.book_lines(pair)
        for a in self.index_rows(S + 0x968, 0x60):
            if self.q(a + 0x28):
                out.append("open %s %d" % (name(self.b(a + 0x48, 20)), self.q(a + 0x28)))
        for a in self.index_rows(S + 0x3F0, 0x70):
            who = name(self.b(a + 0x58, 20))
            for r in self.ring_rows(a, 32):
                out.append("balance %s %s" % (who, " ".join(str(self.q(r + 8 * i)) for i in range(4))))
            if self.q(a + 0x40) or self.q(a + 0x48):
                out.append("volume %s %d %d" % (who, self.q(a + 0x40), self.q(a + 0x48)))
            for r in self.ring_rows(a + 0x20, 24):
                out.append("day %s %d %d" % (who, self.q(r + 8), self.q(r + 16)))
        for r in self.ring_rows(S + 0x5B0, 16):
            out.append("pool %d %d" % (self.q(r), self.q(r + 8)))
        for r in self.ring_rows(S + 0x550, 24):
            out.append("total %d %d" % (self.q(r + 8), self.q(r + 16)))
        for at in self.index_rows(self.F + 0xB0, 0x100):
            for r in self.ring_rows(at + 0xA0, 56):
                out.append("cell %s %d %s" % (
                    name(self.b(at + 0xE8, 20)), self.q(r), " ".join(str(self.q(r + 8 * i)) for i in range(1, 7))))
        out.append("tracker %d" % self.s(self.F + 0x178))
        return out[:1] + sorted(out[1:])


def run(image, got, scenario, patches=None):
    label, users, usdc, ops, *chain = scenario
    chain = chain[0] if chain else older.MAINNET
    w = World(image, got, patches)
    w.open(users, usdc, chain)
    out = ["scenario %s %s %d %d" % (label, users, usdc, chain)]
    for op in ops:
        if "@" in op:
            # The latest order of the user in the books, or one that is not there.
            mine = [int(v.split()[2]) for v in w.state() if v.startswith("rest ") and v.split()[3] == op.split()[1]]
            op = op.replace("@", str(max(mine, default=99)))
        out.append("> " + op)
        out += w.transact(op)
    return out, w
