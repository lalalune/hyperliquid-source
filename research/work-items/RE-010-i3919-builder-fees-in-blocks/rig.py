"""Whole order actions with a builder fee, on the bytes of node #115.

Extends the world of RE-008-i3919-order-batch-emulation-115 (calls 0x5561980, 0x555d440 and
0x58e0280 on one Exchange in memory, no stub of its logic) with what a builder fee needs:

  approve <user> <builder> <fee>    0x3c1a510, the approval writer
  order <user> <builder>|- <row>..  0x5561980 with the builder at request +0x18
  modify <user> <oid> <always> <row>  0x555d440
  cancel <user> <oid>               0x58e0280
  leverage <user> <cross> <n>       0x447c7d0: cross (1) or isolated (0) margin
  cash <user> <amount>              write a cross balance
  terms <discount> <keep> <level>=<discount>,..  referral terms and the stake tiers of the fee state
  fees <user> <taker> <maker> <level> <factor>   the selected fees of a user with a fee row
  refer <user> <referrer>           the referrer of a user with a fee row
  spot <user>                       add a user to the spot index at +0x3f0
  sub <address> <owner>             add a row to the index at +0x3ca0

A builder is `<user>:<fee>` or `<user>:<fee>:<user>=<share>,...`. A row is
`<side>,<price>,<lots>,<tif>[,r]`: side 0 buys, tif 0 is ALO, 1 IOC, 2 GTC and r reduce-only.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "order_batch_115", HERE.parent / "RE-008-i3919-order-batch-emulation-115/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, LIMIT = base.require, base.LIMIT

NAMES = "ABCDEF"
# The addresses of the hl-node tests. The base world has other names for some.
USERS = {n: bytes([b] * 20) for n, b in zip(NAMES, (0x91, 0x23, 0x57, 0x42, 0x05, 0xE7))}
USERS.update({n: bytes([0x60 + i] * 20) for i, n in enumerate("KLMNO")})
base.USERS.clear()
base.USERS.update(USERS)
base.USER_NAMES.clear()
base.USER_NAMES.update({v: k for k, v in USERS.items()})
base.USER_NAMES[bytes([0xFE] * 20)] = "Z"
name = base.USER_NAMES.__getitem__

APPROVE, LEVERAGE, HASH = 0x3C1A510, 0x447C7D0, 0x4717440
# The chain byte at +0xb9a of the Exchange.
LOCAL, MAINNET = 0, 3


def parse_builder(text):
    if text == "-":
        return None
    who, fee, *shares = text.split(":")
    rows = [v.split("=") for v in shares[0].split(",")] if shares else []
    return USERS[who], int(fee), [(USERS[u], int(n)) for u, n in rows]


def parse_row(text):
    side, px, lots, tif, *rest = text.split(",")
    return base.lim(int(side), int(px), int(lots), tif=int(tif), reduce_only=rest == ["r"])


class World(base.OrderBatchWorld):
    def start(self, users, cash, chain):
        self.build(users, cash=cash)
        self.memory.write(self.S + 0xB9A, 1, chain)
        self.spot, self.subs = [], []
        self.builder = None

    def run_batch(self, user_name, builder, rows):
        raw = [self.encode_row(r) for r in rows]
        buf = self.new(56 * len(raw), b"".join(raw))
        self.live[buf] = 56 * len(raw)
        req, sret = self.zero(0x58), self.zero(24)
        self.words(req, len(raw), buf, len(raw), LIMIT)
        if builder:
            who, fee, shares = builder
            at = 8
            if shares:
                at = self.zero(32 * len(shares))
                self.live[at] = 32 * len(shares)
            for i, (user, share) in enumerate(shares):
                self.words(at + 32 * i, share)
                self.memory.put_bytes(at + 32 * i + 8, user)
            self.words(req + 0x18, len(shares), at, len(shares), fee)
            self.memory.put_bytes(req + 0x38, who)
        self.call(base.ORDER_BATCH, (sret, self.S, self.new(20, USERS[user_name]), req))
        ptr, n = self.q(sret + 8), self.q(sret + 16)
        return [self._decode_batch_item(ptr + 0x70 * i) for i in range(n)]

    def reply(self, item):
        if item["ok"]:
            return "%s %d" % (item["tag"], item["oid"])
        reason = "/%d" % item["reason"] if "reason" in item else ""
        return "error %s%s" % (item["status"], reason)

    def add_index(self, at, rows, stride, key):
        """One index map of rows without other content."""
        size = stride * len(rows)
        buf = self.zero(size)
        self.live[buf] = size
        for i, row in enumerate(rows):
            self.memory.put_bytes(buf + stride * i, row)
        self.fill_index(at, buf, [buf + stride * i + key for i in range(len(rows))], HASH)

    def transact(self, line):
        kind, *f = line.split()
        before = len(self.logs)
        if kind == "approve":
            out = self.zero(0x70)
            self.call(APPROVE, (out, self.F, self.new(20, USERS[f[0]]), self.new(20, USERS[f[1]]), int(f[2])))
            head = "approve %#x" % self.u(out, 2)
        elif kind == "order":
            items = self.run_batch(f[0], parse_builder(f[1]), [parse_row(r) for r in f[2:]])
            head = "; ".join(map(self.reply, items))
        elif kind == "modify":
            out = self.run_modify(f[0], int(f[1]), parse_row(f[3]), int(f[2]))
            head = "modify %s" % out["status"]
        elif kind == "cancel":
            head = "cancel %d" % self.run_cancel(f[0], int(f[1]))
        elif kind == "leverage":
            out = self.zero(0x70)
            self.call(LEVERAGE, (out, self.CH, self.new(20, USERS[f[0]]), 0, int(f[1]), int(f[2])))
            head = "leverage %#x" % self.u(out, 2)
        elif kind == "cash":
            self.set_cash(f[0], int(f[1]))
            head = "ok"
        elif kind == "spot":
            self.spot.append(f[0])
            rows = []
            for u in self.spot:
                row = bytearray(0x70)
                row[8:16] = (8).to_bytes(8, "little")
                row[0x58:0x6C] = USERS[u]
                rows.append(bytes(row))
            self.add_index(self.S + 0x3F0, rows, 0x70, 0x58)
            head = "ok"
        elif kind == "sub":
            self.subs.append((f[0], f[1]))
            rows = [bytes(8) + USERS[a] + USERS[b] for a, b in self.subs]
            self.add_index(self.S + 0x3CA0, rows, 48, 8)
            head = "ok"
        elif kind == "terms":
            tiers = [tuple(map(float, v.split("="))) for v in f[2].split(",")]
            at = self.new(16 * len(tiers), b"".join(struct.pack("<2d", *v) for v in tiers))
            self.live[at] = 16 * len(tiers)
            self.words(self.F + 0x30, len(tiers), at, len(tiers))
            self.memory.put_bytes(self.F + 0x88, struct.pack("<2d", float(f[0]), float(f[1])))
            head = "ok"
        elif kind == "fees":
            taker, maker, level, factor = map(float, f[1:])
            row = self.fee_row(f[0])
            # Selected fees, and no trial at +0x70.
            self.memory.put_bytes(row, struct.pack("<Q5d", 1, taker, maker, 0.0, 0.0, level) + bytes(0x48))
            self.memory.put_bytes(row + 0x78, struct.pack("<d", factor))
            head = "ok"
        elif kind == "refer":
            self.memory.put_bytes(self.fee_row(f[0]) + 0xC4, b"\1" + USERS[f[1]])
            head = "ok"
        else:
            raise ValueError(line)
        require(len(self.logs) == before, "unexpected overflow diagnostic")
        return [head] + self.state()

    def fee_row(self, user):
        rows = [a for a in self.index_rows(self.F + 0xB0, 0x100) if self.b(a + 0xE8, 20) == USERS[user]]
        require(len(rows) == 1, "no fee row of the user")
        return rows[0]

    def option(self, at):
        if self.q(at) == LIMIT:
            return None
        ptr, n = self.q(at + 8), self.q(at + 16)
        shares = ",".join("%s=%d" % (name(self.b(ptr + 32 * i + 8, 20)), self.q(ptr + 32 * i)) for i in range(n))
        return "%s:%d%s" % (name(self.b(at + 0x20, 20)), self.q(at + 0x18), ":" + shares if shares else "")

    def state(self):
        s = self.snapshot()
        out = ["next %d count %d/%d" % (s["next_order_id"], s["successes"], s["attempts"])]
        builders, slab = {}, self.q(self.B + 0x88)
        for i in range(self.q(self.B + 0x90)):
            if self.q(slab + 0x110 * i) != 2:
                builders[self.q(slab + 0x110 * i + 0xF0)] = self.option(slab + 0x110 * i + 0x78)
        for level in s["levels"]:
            for o in level["orders"]:
                out.append("rest %d %s %d %d %d %s" % (
                    o["oid"], o["user"], level["side"], level["px"], o["sz"], builders[o["oid"]] or "-"))
        for u in s["users"]:
            out.append("user %s %d %d %d" % (u["user"], u["cross_balance"], u["pos_size"], u["leverage_aggregate"]))
        for at in self.index_rows(self.F + 0xB0, 0x100):
            who = name(self.b(at + 0xE8, 20))
            fees = ",".join("%s=%d" % (name(self.b(r, 20)), self.q(r + 24)) for r in self.ring_rows(at + 0x80, 32))
            out.append("approvals %s %s" % (who, fees or "-"))
            for r in self.ring_rows(at + 0xA0, 56):
                # Words V, U, C, r, F and T of the cell. V is the volume of the user.
                out.append("cell %s %d %s" % (who, self.q(r), " ".join(str(self.q(r + 8 * i)) for i in range(1, 7))))
        for at in self.ring_rows(self.F + 0x138, 56):
            for r in self.ring_rows(at + 24, 16):
                out.append("collected %s %d %d" % (name(self.b(at, 20)), self.q(r), self.q(r + 8)))
        for at in self.index_rows(self.CH + 0x60, 0x98):
            for r in self.ring_rows(at, 72):
                if self.u(r + 8, 4) == 1 and self.q(r + 0x18):
                    out.append("isolated %s %d" % (name(self.b(at + 0x80, 20)), self.s(r + 0x10)))
            if self.q(at + 0x58):
                out.append("volume %s %d %d" % (name(self.b(at + 0x80, 20)), self.q(at + 0x50), self.q(at + 0x58)))
        out.append("tracker %d %d" % (self.s(self.CH + 0x4A8), self.s(self.F + 0x178)))
        return out[:1] + sorted(out[1:])


def load():
    blob = x.BINARY.read_bytes()

    require(hashlib.sha256(blob).hexdigest() == base.TARGET_SHA256, "node #115 digest")
    image = x.Image(blob)
    return image, base.dynamic_imports(image)


def run(image, got, scenario, patches=None):
    label, users, cash, ops, *chain = scenario
    chain = chain[0] if chain else MAINNET
    w = World(image, got, patches)
    w.start(users, cash, chain)
    out = ["scenario %s %s %d %d" % (label, users, cash, chain)]
    for op in ops:
        if "@" in op:
            # The latest order of the user in the book, or one that is not there.
            mine = [int(v.split()[1]) for v in w.state() if v.startswith("rest ") and v.split()[2] == op.split()[1]]
            op = op.replace("@", str(max(mine, default=99)))
        out.append("> " + op)
        out += w.transact(op)
    return out, w
