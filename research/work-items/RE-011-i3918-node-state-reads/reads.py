"""Callbacks of the read precompiles of node #115 on small states:
0x0804 on stakes and 0x0810 on the table of users.

A state is written as text (vectors.txt) and laid out in the memory of the interpreter from that text, so that the
test in hl-node reads the same states. The pinned ELF is read as data and never executed. The machine, the read context
and the dispatch table are those of RE-012-i11361-simulation-reads.
"""
import datetime
import functools
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "simulation_reads", HERE.parent / "RE-012-i11361-simulation-reads" / "verify.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
O, X, require, word, words = W.O, W.X, W.require, W.word, W.words

NICHE = 1 << 63
HASH, SEEDS = 0x4717440, (123, 987)
ROOM, ROOM_SIZE = W.ROOM + 0x20000, 0x40000
USER_ROW, STAKE = 0x60, 0x30                           # bytes of a row
EPOCH = 719_163                                        # days from the year 1 to 1970

USER, OTHER, THIRD = W.USER, W.OTHER, b"\xa3" * 20


def hx(data):
    return data.hex() or "-"


class State:
    """Lines of text: `stake` and `user`."""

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
        self.mem, self.at = self.m.memory, ROOM
        self.mem.put_bytes(W.ROOM, bytes(ROOM + ROOM_SIZE - W.ROOM))
        self.mem.put_bytes(W.CTX, bytes(0x58))
        layout, users = Layout(img, self.mem, self.block), W.SPOT           # no read here looks at the spot state
        for at, value in ((0x08, W.DEXES), (0x20, W.STAKING), (0x40, users)):
            self.mem.write(W.CTX + at, 8, value)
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


def date(day):
    """The packed date of chrono without its flags, from the days since the year 1."""
    at = datetime.date.fromordinal(day)
    return at.year << 13 | at.timetuple().tm_yday << 4


def stake(who, n, wei, day=EPOCH + 20_000, second=3_600, nano=5_999_999):
    return "stake %s %s %d %d %d %d" % (who.hex(), (bytes([n]) * 20).hex(), wei, day, second, nano)


M64 = 2**64 - 1
STAKES = [stake(USER, 9, 40), stake(USER, 3, 2, EPOCH - 1, 86_399, 999_000_000), stake(OTHER, 1, M64, EPOCH, 0, 999_999)]


def states():
    yield State("stakes", STAKES)
    yield State("stakes-as-trees", STAKES, ring=False)
    many = [stake(USER, 200 - n, 10**n, EPOCH + 365 * n, n, n * 1_000_000) for n in range(12)]
    yield State("twelve-stakes", many + [stake(OTHER, 7, 7, EPOCH + 1, 86_399, 1_500_000_000)])
    yield State("twelve-stakes-as-trees", many, ring=False)
    yield State("no-user", [])
    yield State("one-user", ["user " + USER.hex()])
    yield State("five-users", ["user " + who.hex() for who in (USER, THIRD, bytes(20), b"\xff" * 20, b"\x22" * 20)])


def calls(state):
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
PRICED = (("stakes", 0x0804, word(USER)), ("stakes", 0x0804, word(THIRD)),
          ("twelve-stakes", 0x0804, word(USER)), ("one-user", 0x0810, word(USER)))


def vectors(img, patches=None, only=None):
    """The lines of vectors.txt: each state, and its calls with their replies."""
    out = []
    for state in states():
        if only and state.name not in only:
            continue
        world = World(img, state, patches)
        out += ["state " + state.name, *state.lines]
        for suffix, data in calls(state):
            out.append("call %04x %s %d %s" % (suffix, hx(data), GAS, world.read(suffix, data, GAS)))
        for name, suffix, data in PRICED:
            if name == state.name:
                need = int(world.read(suffix, data, GAS).split()[1]) if patches is None else 10_000
                for gas in (999 + 33 * len(data), 1_000 + 33 * len(data), need - 1, need):
                    out.append("call %04x %s %d %s" % (suffix, hx(data), gas, world.read(suffix, data, gas)))
    return out
