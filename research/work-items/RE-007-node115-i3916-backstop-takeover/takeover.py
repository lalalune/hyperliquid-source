"""Whole-call interpretation of node #115's backstop takeover 0x4473d10 (see README.md)."""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

ENTRY = 0x4473D10
MAX = (1 << 64) - 1
TREE = 1 << 63
SEEDS = (123, 987)
CH = x.HEAP_BASE + 0x1000
PLAN = x.HEAP_BASE + 0x1800
IDS = x.HEAP_BASE + 0x1900
WHO = x.HEAP_BASE + 0x1A00
OUT = x.HEAP_BASE + 0x1B00
ARENA = x.HEAP_BASE + 0x2000
LAZY = 0x64FDA80
TIERS = 0x64FB8F0
STATE = 0x78
ROW = 0x98

PANICS = {0x1680C10, 0x1680CBF, 0x1680C30, 0x1680BD0, 0x1680CAB, 0x1680E60, 0x1681DA0, 0x1681DC0}
MALLOC, DEALLOC, REALLOC = 0x6355830, 0x635DE30, 0x635A7A0
ALERT, ONCE = 0x4524E40, 0x5C87D50


class Trap(Exception):
    pass


class Everything:
    """Every #115 function is interpreted unless it is one of the listed hooks."""

    def __init__(self, hooks):
        self.hooks = hooks

    def __contains__(self, target):
        return target not in self.hooks and 0x1200000 <= target < 0x63F0000


def signed(value):
    value &= MAX
    return value - (1 << 64) if value >> 63 else value


class Takeover(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        self.slots = {MALLOC: self.malloc, DEALLOC: lambda _m: None, REALLOC: self.realloc,
                      ALERT: self.alert, ONCE: self.once}
        for va in PANICS:
            self.slots[va] = self.panic
        self.calls = {}
        self.real = Everything(self.slots)
        self.step_limit = 5_000_000
        # Dynamic imports: give each GLOB_DAT slot its own address and serve the C memory functions.
        for slot, hook in ((0x64DFB50, self.memcmp), (0x64DF9F8, self.memcmp), (0x64DF508, self.memcpy),
                           (0x64DF568, self.memcpy), (0x64DF750, self.memset)):
            self.memory.statics[slot] = slot
            self.slots[slot] = hook
        for slot, value in self.rel.items():
            self.memory.statics[slot] = value
        # The lazy default account 0x64fda80 after its initializer 0x44e9f40, and three completed cells.
        self.lazy = bytearray(STATE)
        struct.pack_into("<QQ", self.lazy, 0, 0, 8)
        struct.pack_into("<QQ", self.lazy, 0x28, 0, 8)
        struct.pack_into("<Q", self.lazy, 0x68, 0xF6401A)
        for cell in (0x64FDAF8, 0x64F01D8):
            self.memory.statics[cell] = 0
        inner = self.memory.bytes_at

        def bytes_at(addr, count):
            if LAZY <= addr and addr + count <= LAZY + STATE:
                return bytes(self.lazy[addr - LAZY:addr - LAZY + count])
            if TIERS <= addr and addr + count <= TIERS + len(self.tiers):
                return self.tiers[addr - TIERS:addr - TIERS + count]
            return inner(addr, count)

        self.memory.bytes_at = bytes_at
        self.alerts = []
        self.last = 0
        self.sizes = {}
        # The lazy built-in margin tables 0x64fb8f0 are made by the target's own initializer.
        self.memory.statics[0x64FD8F0] = 0
        self.tiers = b""
        self.top = ARENA
        at = self.take(0x2000)
        self.run(0x38DFB50, {x.RDI: at})
        self.tiers = self.memory.bytes_at(at, 0x2000)
        self.booted = self.memory.bytes_at(ARENA, self.top - ARENA)
        self.start = self.top

    # -- hooks ----------------------------------------------------------------------------------
    def take(self, size):
        at = self.top = (self.top + 15) & ~15
        self.top += size
        if self.top > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("arena full")
        self.sizes[at] = size
        return at

    def malloc(self, m):
        m.regs[x.RAX] = self.take(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        new = self.take(size)
        m.memory.copy(new, old, min(size, self.sizes[old]))
        m.regs[x.RAX] = new

    def memcmp(self, m):
        a = m.memory.bytes_at(m.regs[x.RDI], m.regs[x.RDX])
        b = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = 0 if a == b else MAX if a < b else 1

    def memcpy(self, m):
        dst = m.regs[x.RDI]
        m.memory.copy(dst, m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = dst

    def memset(self, m):
        dst = m.regs[x.RDI]
        m.memory.put_bytes(dst, bytes([m.regs[x.RSI] & 255]) * m.regs[x.RDX])
        m.regs[x.RAX] = dst

    def once(self, _m):
        raise x.Halt("lazy cell not complete at %#x" % self.last)

    def where(self, slot):
        path, line, col = self.image.location(slot, self.rel)
        return "%s:%d:%d" % (path, line, col)

    def alert(self, m):
        self.alerts.append(self.where(m.regs[x.RSI]))

    def panic(self, m):
        for reg in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8):
            if self.rel.get(m.regs[reg]) and m.regs[reg] in self.rel:
                try:
                    raise Trap(self.where(m.regs[reg]))
                except (x.EvidenceError, UnicodeDecodeError, struct.error):
                    pass
        raise Trap("no location at %#x" % self.last)

    def step(self, row):
        self.last = row.va
        return super().step(row)

    # -- layout ---------------------------------------------------------------------------------
    def words(self, at, *values):
        for i, value in enumerate(values):
            self.memory.write(at + 8 * i, 8, value & MAX)

    def word(self, at):
        return self.memory.read(at, 8)

    def hashed(self, user):
        self.memory.put_bytes(WHO + 0x40, user)
        return self.run(0x4717440, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: WHO + 0x40})

    def hashed_asset(self, asset):
        return self.run(0x47172C0, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: asset})

    def index_map(self, owner, entries, hashes, stride_ptr):
        """An indexmap: entries Vec, hashbrown table of positions, two hasher words."""
        buckets = 32
        assert len(entries) <= 28
        base = self.take(8 * buckets + buckets + 16)
        control = base + 8 * buckets
        tags = bytearray([255] * buckets)
        for position, value in enumerate(hashes):
            slot = value & (buckets - 1)
            while tags[slot] != 255:
                slot = (slot + 1) % buckets
            tags[slot] = value >> 57
            self.memory.write(control - 8 * (slot + 1), 8, position)
        self.memory.put_bytes(control, bytes(tags) + bytes(tags[:16]))
        n = len(entries)
        self.words(owner, max(n, 1), stride_ptr, n, control, buckets - 1, 28 - n, n, *SEEDS)

    def flat(self, at, rows, width):
        """The flat form of an L1Map: a VecDeque of (key, value) rows sorted by key."""
        rows = sorted(rows.items())
        data = self.take(width * max(1, len(rows)))
        for i, (key, value) in enumerate(rows):
            self.memory.put_bytes(data + width * i, struct.pack("<Q", key) + value)
        self.words(at, max(1, len(rows)), data, 0, len(rows))

    def tree_set(self, at, users):
        users = sorted(users)
        assert len(users) <= 11
        if not users:
            return self.words(at, 0, 0, 0)
        node = self.take(0xE8)
        self.words(node, 0)
        for i, user in enumerate(users):
            self.memory.put_bytes(node + 8 + 20 * i, user)
        self.memory.write(node + 0xE6, 2, len(users))
        self.words(at, node, 0, len(users))

    def build(self, c):
        m = self.memory
        m.reset(max(self.top - x.HEAP_BASE, 0x2000))
        m.put_bytes(ARENA, self.booted)
        self.top, self.sizes, self.alerts = self.start, {}, []
        m.put_bytes(CH, bytes(0x600))
        m.put_bytes(PLAN, bytes(0x100))
        m.put_bytes(IDS, bytes(0x100))
        metas = self.take(32 * max(1, len(c["metas"])))
        for i, (table, isolated) in enumerate(c["metas"]):
            m.put_bytes(metas + 32 * i, struct.pack("<QQQII", 0, 8, 0, table, isolated))
        self.words(CH, len(c["metas"]), metas, len(c["metas"]))
        self.words(CH + 0x50, c["dex"])
        prices = self.take(96 * max(1, len(c["marks"])))
        m.put_bytes(prices, bytes(96 * max(1, len(c["marks"]))))
        for i, px in enumerate(c["marks"]):
            self.words(prices + 96 * i, px ^ 0x5A5A, 0, 0, 0, px, 0, 0, 0, px ^ 0x3C3C)
        self.words(CH + 0x148, len(c["marks"]), prices, len(c["marks"]))
        m.write(CH + 0x509, 1, c["max_leverage"])
        # Margin tables: one tree leaf of u32 -> 64-byte tables with 40-byte tiers.
        leaf = self.take(0x2F8)
        m.put_bytes(leaf, bytes(0x2F8))
        for i, (number, tiers) in enumerate(sorted(c["tables"].items())):
            data = self.take(40 * len(tiers))
            for j, (low, leverage, deduction) in enumerate(tiers):
                self.words(data + 40 * j, low, 0, 0, deduction, leverage)
            self.words(leaf + 64 * i + 0x18, len(tiers), data, 0, len(tiers))
            m.write(leaf + 0x2C8 + 4 * i, 4, number)
        m.write(leaf + 0x2F6, 2, len(c["tables"]))
        self.words(CH + 0x30, TREE, leaf, 0, len(c["tables"]))
        # Accounts.
        users = list(c["accounts"].items())
        data = self.take(ROW * max(1, len(users)))
        hashes = [self.hashed(user) for user, _ in users]
        for i, (user, account) in enumerate(users):
            at = data + ROW * i
            m.put_bytes(at, bytes(self.lazy))
            self.flat(at, {a: struct.pack("<IIqqqqqQQ", p["iso"], p["lev"], p["raw"], p["szi"], p["fund"][0], p["fund"][1],
                                          p["fund"][2], p["entry"], p["table"]) for a, p in account["positions"].items()}, 72)
            self.words(at + 0x20, sum(p["szi"] != 0 for p in account["positions"].values()))
            self.words(at + 0x48, account["cash"])
            self.words(at + 0x50, *account["other"])
            self.words(at + STATE, hashes[i])
            m.put_bytes(at + 0x80, user)
        self.index_map(CH + 0x60, users, hashes, data)
        # Per-user open-order margin rows.
        ledgers = list(c["orders"].items())
        data = self.take(0x70 * max(1, len(ledgers)))
        hashes = [self.hashed(user) for user, _ in ledgers]
        for i, (user, ledger) in enumerate(ledgers):
            at = data + 0x70 * i
            rows = list(ledger["assets"].items())
            inner = self.take(0x48 * max(1, len(rows)))
            keys = [self.hashed_asset(asset) for asset, _ in rows]
            for j, (asset, r) in enumerate(rows):
                self.words(inner + 0x48 * j, r["px"], *r["value"], *r["qty"], r["size"], r["lev"], keys[j], asset)
            self.index_map(at, rows, keys, inner)
            self.words(at + 0x48, ledger["aggregate"], hashes[i])
            m.put_bytes(at + 0x58, user)
        self.index_map(CH + 0xA8, ledgers, hashes, data)
        self.flat(CH + 0xF0, {a: struct.pack("<q", v) for a, v in c["absolute"].items()}, 16)
        self.tree_set(CH + 0x110, c["active"])
        self.tree_set(CH + 0x128, c["touched"])
        self.words(CH + 0x4B8, c["reserve"])
        self.words(IDS + 0x40, c["next_id"])
        # Plan: liquidators, asset -> liquidator, default liquidator.
        n = len(c["liquidators"])
        data = self.take(20 * max(1, n))
        for i, user in enumerate(c["liquidators"]):
            m.put_bytes(data + 20 * i, user)
        self.words(PLAN, n, data, n)
        self.flat(PLAN + 0x18, {a: user + bytes(4) for a, user in c["routes"].items()}, 32)
        m.put_bytes(PLAN + 0x38, c["fallback"])
        m.put_bytes(WHO, c["user"])

    # -- reading back ---------------------------------------------------------------------------
    def leaf_rows(self, node, height, width, parent):
        """Rows of a B-tree of u64 keys whose values of `width` bytes come first (parent, keys, idx, len, edges)."""
        keys = parent + 8
        count = self.memory.read(node + keys + 90, 2)
        edges = node + keys + 96
        for i in range(count):
            if height:
                yield from self.leaf_rows(self.word(edges + 8 * i), height - 1, width, parent)
            yield self.word(node + keys + 8 * i), node + width * i
        if height:
            yield from self.leaf_rows(self.word(edges + 8 * count), height - 1, width, parent)

    def l1map(self, at, width):
        cap, a, b, n = (self.word(at + 8 * i) for i in range(4))
        if cap == TREE:
            rows = list(self.leaf_rows(a, b, width, 11 * width)) if n else []
            assert len(rows) == n, "tree length"
            return rows
        return [(self.word(p), p + 8) for p in (a + (width + 8) * ((b + i) % cap) for i in range(n))]

    def set_rows(self, node, height):
        count = self.memory.read(node + 0xE6, 2)
        for i in range(count):
            if height:
                yield from self.set_rows(self.word(node + 0xE8 + 8 * i), height - 1)
            yield self.memory.bytes_at(node + 8 + 20 * i, 20)
        if height:
            yield from self.set_rows(self.word(node + 0xE8 + 8 * count), height - 1)

    def read_set(self, at):
        root, height, n = (self.word(at + 8 * i) for i in range(3))
        rows = list(self.set_rows(root, height)) if root else []
        assert len(rows) == n and rows == sorted(rows), "set length"
        return rows

    def after(self):
        m = self.memory
        accounts = {}
        for i in range(self.word(CH + 0x70)):
            at = self.word(CH + 0x68) + ROW * i
            positions = {}
            for asset, p in self.l1map(at, 64):
                iso, lev, raw, szi, f0, f1, f2, entry, table = struct.unpack("<IIqqqqqQI", m.bytes_at(p, 60))
                positions[asset] = dict(iso=iso & 255, lev=lev, raw=raw, szi=szi, fund=[f0, f1, f2], entry=entry, table=table)
            accounts[m.bytes_at(at + 0x80, 20)] = dict(
                cash=signed(self.word(at + 0x48)), count=self.word(at + 0x20), positions=positions,
                other=[self.word(at + 0x50 + 8 * j) for j in range(3)])
        orders = {}
        for i in range(self.word(CH + 0xB8)):
            at = self.word(CH + 0xB0) + 0x70 * i
            rows = {}
            for j in range(self.word(at + 0x10)):
                r = [self.word(self.word(at + 8) + 0x48 * j + 8 * k) for k in range(9)]
                rows[r[8]] = dict(size=signed(r[5]), lev=r[6] & 0xFFFFFFFF)
            orders[m.bytes_at(at + 0x58, 20)] = dict(aggregate=self.word(at + 0x48), assets=rows)
        absolute = self.word(CH + 0xF0)
        sizes = {}
        if absolute == TREE:  # both halves are 8 bytes wide: parent, keys, values
            def walk(node, height):
                count = m.read(node + 0xBA, 2)
                for i in range(count):
                    if height:
                        walk(self.word(node + 0xC0 + 8 * i), height - 1)
                    sizes[self.word(node + 8 + 8 * i)] = signed(self.word(node + 0x60 + 8 * i))
                if height:
                    walk(self.word(node + 0xC0 + 8 * count), height - 1)
            walk(self.word(CH + 0xF8), self.word(CH + 0x100))
            assert len(sizes) == self.word(CH + 0x108)
        else:
            sizes = {a: signed(self.word(p)) for a, p in self.l1map(CH + 0xF0, 8)}
        return dict(accounts=accounts, orders=orders, absolute=sizes, active=self.read_set(CH + 0x110),
                    touched=self.read_set(CH + 0x128), reserve=self.word(CH + 0x4B8), next_id=self.word(IDS + 0x40))

    def events(self):
        rows = []
        for i in range(self.word(OUT + 0x18)):
            at = self.word(OUT + 0x10) + 0x68 * i
            tag, asset, _cap, data, n, number, ntl, value = (self.word(at + 8 * k) for k in range(8))
            taken = [[self.word(data + 24 * k), signed(self.word(data + 24 * k + 8)), signed(self.word(data + 24 * k + 16))]
                     for k in range(n)]
            rows.append(dict(isolated=asset if tag & 1 else None, taken=taken, id=number, ntl=ntl, value=signed(value),
                             liquidator=self.memory.bytes_at(at + 0x40, 20), user=self.memory.bytes_at(at + 0x54, 20)))
        return rows

    def probe(self, c):
        self.build(c)
        self.seen = set()
        isolated = c["isolated"]
        args = {x.RDI: OUT, x.RSI: CH, x.RDX: WHO, x.RCX: int(isolated is not None),
                x.R8: isolated if isolated is not None else 0, x.R9: PLAN}
        try:
            self.run(ENTRY, args, (IDS,))
        except Trap as trap:
            return dict(panic=str(trap), alerts=self.alerts)
        tag = self.memory.read(OUT, 2)
        if tag == 0x1A2:
            result = dict(events=self.events())
        elif tag == 0x21:
            result = dict(error=[tag, self.memory.bytes_at(OUT + 2, 20), self.word(OUT + 0x18), self.word(OUT + 0x20)])
        elif tag == 0x22:
            result = dict(error=[tag, self.word(OUT + 8)])
        else:
            result = dict(error=[tag])
        return dict(result, alerts=self.alerts, after=self.after())
