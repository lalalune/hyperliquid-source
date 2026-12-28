"""Callbacks of the read precompiles of node #115 on small states:
0x0800, 0x0806, 0x0807, 0x080a, 0x080f and 0x0813 on DEXes,
0x0804 on stakes and 0x0810 on the table of users. 0x0803 runs on one state, whose prices are beyond 63 bits.

A state is written as text (vectors.txt) and laid out in the memory of the interpreter from that text, so that the
test in hl-node reads the same states. The pinned ELF is read as data and never executed. The machine, the read context
and the dispatch table are those of RE-012-i11361-simulation-reads.
"""
import datetime
import functools
import importlib.util
import pathlib
import random
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "simulation_reads", HERE.parent / "RE-012-i11361-simulation-reads" / "verify.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
O, X, require, word, words = W.O, W.X, W.require, W.word, W.words

NICHE = 1 << 63
HASH, SEEDS = 0x4717440, (123, 987)
# The end of `Option::unwrap()` on a `None`: the text at 0x46e992. The rest of the panic is not interpreted.
UNWRAP_NONE = 0x1680C10
ROOM, ROOM_SIZE = W.ROOM + 0x20000, 0x40000
USER_ROW, STAKE = 0x60, 0x30                           # bytes of a row
DEX, ACCOUNT, POSITION, TABLE, TIER = 0x510, 0x98, 0x48, 0x48, 0x28
EPOCH = 719_163                                        # days from the year 1 to 1970

USER, OTHER, THIRD = W.USER, W.OTHER, b"\xa3" * 20
USD = 1_000_000


def hx(data):
    return data.hex() or "-"


class State:
    """Lines of text: `dex`, then its `asset`, `table`, `account` and `position` lines; `stake` and `user` lines."""

    def __init__(self, name, lines, ring=True):
        self.name, self.lines, self.ring = name, lines, ring

    def rows(self, kind):
        return [line.split()[1:] for line in self.lines if line.split()[0] == kind]


@functools.cache
def digest(img, key):
    m = O.machine(img)
    O.S.heap(m)
    m.memory.put_bytes(W.ROOM, key)
    m.run(HASH, {X.RDI: SEEDS[0], X.RSI: SEEDS[1], X.RDX: W.ROOM})
    return m.regs[X.RAX]


class Layout:
    """Writes the parts of a state into the memory `mem`; `block` gives new room for some bytes."""

    def __init__(self, img, mem, block):
        self.img, self.mem, self.block = img, mem, block

    def words(self, at, *values):
        self.mem.put_bytes(at, struct.pack("<%dQ" % len(values), *(v % 2**64 for v in values)))

    def index(self, owner, rows, stride, key):
        """An index map: rows, and tags with the places. With one row the target compares the key only."""
        at, tags = self.block(b"".join(r.ljust(stride, b"\0") for r in rows), stride), self.block(bytes(0x130)) + 0x100
        control = bytearray(b"\xff" * 32)
        for i, row in enumerate(rows):
            hashed = digest(self.img, row[key:key + 20])
            slot = next(s % 32 for s in range(hashed, hashed + 32) if control[s % 32] == 0xFF)
            control[slot] = hashed >> 57
            self.words(tags - 8 * (slot + 1), i)
        self.mem.put_bytes(tags, bytes(control) + bytes(control[:16]))
        self.words(owner, max(len(rows), 1), at, len(rows), tags, 31, 28 - len(rows), len(rows), *SEEDS)

    def users(self, at, state):
        self.index(at, [bytes(0x48) + bytes.fromhex(who) for who, in state.rows("user")], USER_ROW, 0x48)

    def dexes(self, at, state):
        rows, dex = [], None
        for line in state.lines:
            kind, *f = line.split()
            if kind == "dex":
                rows.append(dex := dict(asset=[], table=[], account=[], position=[]))
            elif dex is not None and kind in dex:
                dex[kind].append(f)
        base = self.block(bytes(DEX * len(rows)), 16)
        self.words(at, len(rows), base, len(rows))
        for n, dex in enumerate(rows):
            self.dex(base + DEX * n, n, dex, state.ring)

    def dex(self, at, n, dex, ring):
        assets, prices = b"", b""
        for name, table, flag, decimals, oracle, mark in dex["asset"]:
            name = bytes.fromhex(name.strip("-"))
            text = self.block(name) if name else 1
            assets += struct.pack("<3QIBB2x", len(name), text, len(name), int(table), int(flag), int(decimals))
            prices += struct.pack("<12Q", int(oracle), 11, 12, 13, int(mark), 21, 22, 23, 31, 32, 33, 34)
        count = len(dex["asset"])
        self.words(at, count, self.block(assets, 8), count)
        self.words(at + 0x148, count, self.block(prices, 8), count)
        self.words(at + 0x50, n)
        self.mem.write(at + 0x509, 1, 5)               # the largest leverage for a withdrawal, which only 0x0803 reads
        self.tables(at + 0x30, sorted((int(t), tiers) for t, tiers in dex["table"]), ring)
        accounts = []
        for who, cash in dex["account"]:
            held = sorted((int(p[1]), list(map(int, p[2:]))) for p in dex["position"] if p[0] == who)
            data = b"".join(struct.pack("<QIIqqqqqQQ", asset, *p) for asset, p in held)
            row = struct.pack("<4Q", max(len(held), 1), self.block(data, POSITION), 0, len(held)).ljust(0x48, b"\0")
            accounts.append((row + struct.pack("<q", int(cash))).ljust(0x80, b"\0") + bytes.fromhex(who))
        self.index(at + 0x60, accounts, ACCOUNT, 0x80)

    def tables(self, at, tables, ring):
        values = []
        for _, tiers in tables:
            rows = [tuple(map(int, t.split(":"))) for t in tiers.split(",") if t != "-"]
            data = b"".join(struct.pack("<5Q", lower, 0, 0, deduction, leverage) for lower, leverage, deduction in rows)
            values.append(struct.pack("<7Q", 0, 1, 0, max(len(rows), 1), self.block(data, TIER), 0, len(rows)).ljust(0x40, b"\0"))
        keys = [number for number, _ in tables]
        if ring:                                       # a ring whose rows begin in its middle
            size = len(keys) + 1
            data = bytearray(TABLE * size)
            for i, (key, value) in enumerate(zip(keys, values)):
                slot = (len(keys) // 2 + 1 + i) % size * TABLE
                data[slot:slot + TABLE] = struct.pack("<Q", key) + value
            self.words(at, size, self.block(bytes(data)), len(keys) // 2 + 1, len(keys))
            return
        leaf = self.block(b"".join(values), 0x300)
        for i, key in enumerate(keys):
            self.mem.write(leaf + 0x2C8 + 4 * i, 4, key)
        self.mem.write(leaf + 0x2F6, 2, len(keys))
        self.words(at, NICHE, leaf if keys else 0, 0, len(keys))

    def spot(self, at, state):
        """The count of tokens, and the balances (total, hold, entry notional) of each user by token."""
        for count, in state.rows("tokens"):
            self.mem.write(at + 0x38, 8, int(count))
        users = {}
        for who, *row in state.rows("balance"):
            users.setdefault(bytes.fromhex(who), []).append(struct.pack("<4Q", *map(int, row)))
        rows = [struct.pack("<4Q", len(r), self.block(b"".join(sorted(r))), 0, len(r)).ljust(0x58, b"\0") + who for who, r in users.items()]
        self.index(at + 0x370, rows, 0x70, 0x58)

    def free_stake(self, at, state):
        """What a user has left to stake, and its withdrawals on the way (wei, count)."""
        for place, kind, keys_at, len_at, values_at in ((0x228, "free", 0x110, 0x1EE, 8), (0x268, "pending", 0xB8, 0x196, 0)):
            rows = state.rows(kind)
            node = self.block(b"", 0x400)
            W.tree(self.mem, at + place, node, len(rows))
            if rows:
                size = 3 if kind == "free" else 2
                values = [struct.pack("<%dQ" % size, *(list(map(int, r[1:])) + [0, 0])[:size]) for r in rows]
                W.leaf(self.mem, node, [bytes.fromhex(r[0]) for r in rows], keys_at, len_at, values, values_at)

    def stakes(self, at, state):
        users = {}
        for user, validator, wei, day, second, nano in state.rows("stake"):
            row = struct.pack("<QIII4x", int(wei), date(int(day)), int(second), int(nano))
            users.setdefault(bytes.fromhex(user), []).append((bytes.fromhex(validator), row))
        maps = [(user, self.stake_ring(rows) if state.ring else self.stake_tree(rows)) for user, rows in sorted(users.items())]
        if state.ring:
            data = b"".join(user + bytes(4) + value for user, value in maps)
            self.words(at, max(len(maps), 1), self.block(data, 0x38), 0, len(maps))
            return
        leaf = self.block(b"".join(value for _, value in maps), 0x250)
        for i, (user, _) in enumerate(maps):
            self.mem.put_bytes(leaf + 0x168 + 20 * i, user)
        self.mem.write(leaf + 0x246, 2, len(maps))
        self.words(at, NICHE, leaf if maps else 0, 0, len(maps))

    def stake_ring(self, rows):
        size, data = len(rows) + 1, bytearray(STAKE * (len(rows) + 1))
        for i, (validator, row) in enumerate(sorted(rows)):
            slot = (len(rows) // 2 + 1 + i) % size * STAKE
            data[slot:slot + STAKE] = validator + bytes(4) + row
        return struct.pack("<4Q", size, self.block(bytes(data)), len(rows) // 2 + 1, len(rows))

    def stake_tree(self, rows):
        """A leaf, or a root with one row between two leaves."""
        def node(rows):
            at = self.block(bytes(8) + b"".join(row for _, row in rows), 0x250)
            for i, (validator, _) in enumerate(rows):
                self.mem.put_bytes(at + 0x110 + 20 * i, validator)
            self.mem.write(at + 0x1EE, 2, len(rows))
            return at
        rows = sorted(rows)
        if len(rows) <= 11:
            return struct.pack("<4Q", NICHE, node(rows), 0, len(rows))
        half = len(rows) // 2
        root = node(rows[half:half + 1])
        for i, part in enumerate((rows[:half], rows[half + 1:])):
            child = node(part)
            self.words(child, root)
            self.mem.write(child + 0x1EC, 2, i)
            self.words(root + 0x1F0 + 8 * i, child)
        return struct.pack("<4Q", NICHE, root, 1, len(rows))


class World:
    """A machine with one state in its read context."""

    def __init__(self, img, state, patches=None):
        self.img, self.m = img, O.machine(img, patches)
        O.S.heap(self.m)
        self.m.calls[UNWRAP_NONE] = self.m.slots[UNWRAP_NONE] = panic
        self.mem, self.at = self.m.memory, ROOM
        self.mem.put_bytes(W.ROOM, bytes(ROOM + ROOM_SIZE - W.ROOM))
        self.mem.put_bytes(W.CTX, bytes(0x58))
        layout, users = Layout(img, self.mem, self.block), W.SPOT           # no read here looks at the spot state
        for at, value in ((0x08, W.DEXES), (0x20, W.STAKING), (0x40, users)):
            self.mem.write(W.CTX + at, 8, value)
        layout.dexes(W.DEXES, state)
        layout.stakes(W.STAKING + 0xF0, state)
        layout.users(users, state)

    def block(self, data, size=None):
        at, data = self.at, data.ljust(size or len(data), b"\0")
        self.mem.put_bytes(at, data)
        self.at += (len(data) + 31) // 16 * 16
        require(self.at <= ROOM + ROOM_SIZE, "room")
        return at

    def read(self, suffix, data, gas):
        m, mem = self.m, self.mem
        mem.put_bytes(W.INPUT, data)
        m.run(W.callback(self.img, suffix), {X.RDI: O.OUT, X.RSI: W.CTX, X.RDX: W.INPUT, X.RCX: len(data), X.R8: gas})
        table, first, second, _, used = words(mem.bytes_at(O.OUT, 0x28))
        if table:
            return "ok %d %s" % (used, hx(mem.bytes_at(first, second)))
        if first == NICHE | 1:
            return "gas"
        text = mem.bytes_at(second, words(mem.bytes_at(O.OUT + 0x18, 8))[0]).decode()
        return "error " + text.replace(" ", "_")


def panic(m):
    raise X.Halt("panic")


def date(day):
    """The packed date of chrono without its flags, from the days since the year 1."""
    at = datetime.date.fromordinal(day)
    return at.year << 13 | at.timetuple().tm_yday << 4


def asset(name, table=20, flag=0, decimals=5, oracle=1_000, mark=1_004):
    return "asset %s %d %d %d %d %d" % (hx(name), table, flag, decimals, oracle, mark)


def account(who, cash):
    return "account %s %d" % (who.hex(), cash)


def position(who, number, size, leverage, isolated=0, raw=0, entry=0, table=20, funding=(5, -6, 7)):
    return "position %s %d %d %d %d %d %d %d %d %d %d" % (who.hex(), number, isolated, leverage, raw, size, *funding, entry, table)


def stake(who, n, wei, day=EPOCH + 20_000, second=3_600, nano=5_999_999):
    return "stake %s %s %d %d %d %d" % (who.hex(), (bytes([n]) * 20).hex(), wei, day, second, nano)


M64 = 2**64 - 1
MAIN = ["dex", asset(b"BTC", 40), asset(b"ETH", 0, mark=7_000_000, oracle=2**63 - 1, decimals=4), asset(b"A" * 32, 50, decimals=0),
        asset(b"", 51), asset(b"B" * 33, 1, mark=1, oracle=0), asset(b"kX", 49),
        "table 50 0:25:0,1000000:10:5", "table 51 -"]
CREATED = ["dex", asset(b"abc:FOO", 3, 1, 2, 10_500_000, 10_400_000), asset(b"abc:B", 51, 2, 0, 5, 0), asset(b"abc:C", 10, 0, 6, M64, M64 - 1),
           "table 50 0:50:0", "table 51 0:7:0,500000:3:9",
           "dex", asset(b"q:Z", 21, 1), "table 50 0:50:0"]
HELD = [account(USER, -1_234_567), position(USER, 0, 3, 7, entry=2_900), position(USER, 1, -2, 3, isolated=1, raw=20 * USD, entry=13 * USD, table=0),
        position(USER, 2, 0, 9, isolated=1, table=50), position(USER, 5, 0, 12, raw=77, table=49),
        account(OTHER, 50 * USD), position(OTHER, 0, -40, 40, isolated=1, raw=-5, entry=M64, table=40), account(THIRD, 0)]
STAKES = [stake(USER, 9, 40), stake(USER, 3, 2, EPOCH - 1, 86_399, 999_000_000), stake(OTHER, 1, M64, EPOCH, 0, 999_999)]


# Mark prices around 63 bits and an everyday one, and one user after another: cash, then records. For the last user the sum
# of values leaves 64 bits. There hl-node has no answer for 0x0803, so only 0x080f is asked.
HIGH = ["dex", asset(b"A", mark=2**63 - 1), asset(b"B", mark=2**63), asset(b"C", mark=M64), asset(b"D")]
RECORDS = ((5, ()), (5, [(0, 0, 7)]), (5, [(1, 0, 7)]), (5, [(1, 0, 7, 1)]), (5, [(2, 1, 7)]), (5, [(2, -1, 7, 1, 9)]), (-5, [(0, 1, 7)]),
           (5, [(0, 2, 7)]), (5, [(0, -2, 7, 1)]), (9_999, [(1, 0, 3, 1), (3, 500, 7)]), (9_999, [(1, 0, 3), (3, 500, 7)]), (5, [(0, 1, 7)]))
HOLDERS = [bytes([0xC0 + n]) * 20 for n in range(len(RECORDS))]


def drawn(count=24, seed=0x3BEB980):
    """An account with up to four positions, long and short, cross and isolated, in units that do not divide evenly."""
    r = random.Random(seed)
    for _ in range(count):
        marks = [r.choice([1, 999, 1_004, 7_000_001, 10**10]) for _ in range(4)]
        lines = ["dex", *(asset(b"M%d" % n, r.choice([3, 20, 40]), mark=mark) for n, mark in enumerate(marks))]
        lines.append(account(USER, r.choice([0, -1, 1, r.randrange(-10**9, 10**9), r.randrange(10**13)])))
        for number, mark in enumerate(marks):
            if r.random() < .7:
                size, isolated = r.choice([-1, 1]) * r.choice([1, 3, r.randrange(10**5)]), int(r.random() < .5)
                raw = r.choice([0, -size * mark, r.randrange(-10**9, 10**9)]) if isolated else 0
                lines.append(position(USER, number, size, r.choice([1, 3, 7, 40]), isolated, raw, r.randrange(10**12)))
        yield lines


def states():
    yield State("one-dex", MAIN + HELD[:5])
    yield State("three-dexes", MAIN + HELD + CREATED)
    yield State("three-dexes-as-trees", MAIN + HELD + CREATED, ring=False)
    yield from (State("drawn-%d" % n, lines) for n, lines in enumerate(drawn()))
    held = [line for who, (cash, rows) in zip(HOLDERS, RECORDS) for line in (account(who, cash), *(position(who, *row) for row in rows))]
    yield State("prices-over-63-bits", HIGH + held)
    yield State("stakes", STAKES)
    yield State("stakes-as-trees", STAKES, ring=False)
    many = [stake(USER, 200 - n, 10**n, EPOCH + 365 * n, n, n * 1_000_000) for n in range(12)]
    yield State("twelve-stakes", many + [stake(OTHER, 7, 7, EPOCH + 1, 86_399, 1_500_000_000)])
    yield State("twelve-stakes-as-trees", many, ring=False)
    yield State("no-user", [])
    yield State("one-user", ["user " + USER.hex()])
    yield State("five-users", ["user " + who.hex() for who in (USER, THIRD, bytes(20), b"\xff" * 20, b"\x22" * 20)])


POSITIONS, OF_ASSET = (0x0800, 0x0813), (0x0806, 0x0807, 0x080A)


def calls(state):
    if state.name.startswith("drawn"):
        yield 0x080F, word(0) + word(USER)
        yield from ((0x0813, word(USER) + word(number)) for number in range(4))
    elif state.name == "prices-over-63-bits":
        yield from ((0x0806, word(number)) for number in range(4))
        for who in HOLDERS[:-1]:
            yield from ((0x0803, word(who)), (0x080F, word(0) + word(who)), (0x0813, word(who) + word(1)))
        yield 0x080F, word(0) + word(HOLDERS[-1])
    elif "dex" in state.lines:
        for number in (0, 1, 2, 3, 4, 5, 6, 9_999, 10_000, 10_001, 10_002, 10_003, 20_000, 20_001, 30_000, 2**32 - 1):
            yield from ((suffix, word(number)) for suffix in OF_ASSET)
        for who in (USER, OTHER, THIRD, b"\x05" * 20):
            for number in (0, 1, 2, 3, 4, 5, 6, 10_000, 10_001, 10_002, 10_003, 20_000, 65_535, 65_536, 2**32 - 1, 2**32):
                yield from ((suffix, word(who) + word(number)) for suffix in POSITIONS)
            yield from ((0x080F, word(dex) + word(who)) for dex in (0, 1, 2, 3, 2**32 - 1, 2**32))
        for suffix, data in ((0x0806, word(0)), (0x080A, word(2)), (0x0800, word(USER) + word(0)), (0x080F, word(0) + word(USER))):
            yield from ((suffix, bad) for bad in (b"", data[:-1], b"\1" + data[1:], data + b"\7"))
    if state.rows("stake"):
        for who in (USER, OTHER, THIRD):
            yield 0x0804, word(who)
        yield from ((0x0804, bad) for bad in (b"", word(USER)[:31], b"\1" + word(USER)[1:], word(USER) + b"\7"))
    if state.name.endswith(("-user", "-users")):
        rows = [bytes.fromhex(who) for who, in state.rows("user")]
        for who in dict.fromkeys((USER, OTHER, THIRD, USER[:19] + b"\x15", b"\5" * 20, *rows)):
            yield 0x0810, word(who)
        yield from ((0x0810, bad) for bad in (b"", word(USER)[:31], b"\1" + word(USER)[1:], word(USER) + b"\7"))


GAS = 1_000_000
# A state and a call whose reply is tried with less gas as well.
PRICED = (("three-dexes", 0x0800, word(USER) + word(0)), ("three-dexes", 0x0813, word(USER) + word(10_000)),
          ("three-dexes", 0x080F, word(0) + word(USER)), ("three-dexes", 0x080A, word(4)), ("three-dexes", 0x080A, word(3)),
          ("three-dexes", 0x0806, word(10_000)), ("stakes", 0x0804, word(USER)), ("stakes", 0x0804, word(THIRD)),
          ("twelve-stakes", 0x0804, word(USER)), ("one-user", 0x0810, word(USER)))


def answer(world, name, *call):
    """The reply, or `stop` where #115 panics. Only the state with the high prices has such calls."""
    try:
        return world.read(*call)
    except X.Halt as stop:
        if name != "prices-over-63-bits" or str(stop) != "panic":
            raise
        return "stop"


def vectors(img, patches=None, only=None):
    """The lines of vectors.txt: each state, and its calls with their replies."""
    out = []
    for state in states():
        if only and state.name not in only:
            continue
        world = World(img, state, patches)
        out += ["state " + state.name, *state.lines]
        for suffix, data in calls(state):
            out.append("call %04x %s %d %s" % (suffix, hx(data), GAS, answer(world, state.name, suffix, data, GAS)))
        for name, suffix, data in PRICED:
            if name == state.name:
                need = int(world.read(suffix, data, GAS).split()[1]) if patches is None else 10_000
                for gas in (999 + 33 * len(data), 1_000 + 33 * len(data), need - 1, need):
                    out.append("call %04x %s %d %s" % (suffix, hx(data), gas, world.read(suffix, data, gas)))
    return out
