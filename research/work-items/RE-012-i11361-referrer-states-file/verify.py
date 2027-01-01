#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the file that node #115 makes for a referrerStates fileSnapshot.

Interprets 0x273bd20 (/info) and its twin 0x273bb10 (compute-referrer-states) whole on a modelled state: the walk over the users, the referral state of
each owner, the sort by address, and the JSON or MessagePack writer all run from the bytes of the
pinned ELF, which is read as data and never executed. Served: the allocator, memcpy, memcmp, bcmp,
the thread-local lookup 0x5bbd780 (a worker of a pool that reports no threads, so rayon does not
split the walk), ensure_dirs 0x15020f0 and the staged file write 0x15024a0. Prints the observations
and compares vectors.json, or writes it with --write.
"""
import importlib.util
import itertools
import json
import pathlib
import struct
import sys
from datetime import date

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "token_annotation_115", HERE.parent / "RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
X, D, require = T.X, T.D, T.require

ENSURE_DIRS, WRITE, TLS, BOUNDS = 0x15020F0, 0x15024A0, 0x5BBD780, 0x1680C10
MEMCMP_SLOT, FAKE_MEMCMP, FAKE_DROP = 0x64DFB50, 0xFEED7000, 0xFEED6000
H = X.HEAP_BASE
REQUEST, PATH, FAILURE, WORKER = H + 0x700, H + 0x780, H + 0x900, H + 0xA00
BULK = H + 0x20000                                   # everything the state points to
STATE_HEIGHT, SPOT = 0x28, 0x90                      # height and spot clearinghouse in both states
# Function, and where its state keeps the users (pointer, length) and the fee tracker.
INFO, COMMAND = (0x273BD20, 0x14E0, 0x1348), (0x273BB10, 0x970, 0x7D8)
FEE_USERS, FEE_REFERRERS = 0xB0, 0xF8                # maps of the fee tracker
USER_ROW, FEE_ROW, REFERRER_ROW, LINK_ROW, CELL_ROW, TOKEN_ROW = 0x60, 0x100, 0x68, 0x20, 0x38, 0x158
KEYS = (0x0706050403020100, 0x0F0E0D0C0B0A0908)      # of the hash of the fee users
MASK = (1 << 64) - 1
HEIGHT = 1


def rol(value, by):
    return (value << by | value >> 64 - by) & MASK


def siphash13(data, k0, k1):
    v = [k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573]

    def rounds(count):
        for _ in range(count):
            v[0] = (v[0] + v[1]) & MASK; v[1] = rol(v[1], 13) ^ v[0]; v[0] = rol(v[0], 32)
            v[2] = (v[2] + v[3]) & MASK; v[3] = rol(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & MASK; v[3] = rol(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & MASK; v[1] = rol(v[1], 17) ^ v[2]; v[2] = rol(v[2], 32)
    tail = len(data) % 8
    words = struct.unpack(f"<{len(data) // 8}Q", data[:len(data) - tail])
    for word in (*words, int.from_bytes(data[len(data) - tail:], "little") | len(data) % 256 << 56):
        v[3] ^= word
        rounds(1)
        v[0] ^= word
    v[2] ^= 0xFF
    rounds(3)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def address(n):
    """Addresses whose byte order is not the order of n."""
    return bytes([n * 73 % 256, n]).hex() + "5a" * 17 + f"{n:02x}"


def cell(volume=0, reward=0, paid=0, net=0, protocol=0, third=0):
    """The 48-byte fee cell of a token: words +0, +8, +0x10, +0x18, +0x20, +0x28."""
    return dict(volume=volume, credit=reward, third=third, paid=paid, net=net, protocol=protocol)


def moment(days, seconds, nanos):
    """The date word of 0x2f104c7 (year << 13 | ordinal << 4 | flags), seconds and nanoseconds."""
    day = date.fromordinal(days)
    return struct.pack("<3I", day.year << 13 | day.timetuple().tm_yday << 4, seconds, nanos)


# Tokens by index: wei decimals. The registered owners with their code and links, the fee cells by
# user and token, the users the state knows, and the users of the fee tracker.
DECIMALS = [8, 5, 0, 18]
O = [address(n) for n in range(1, 6)]
U = [address(n) for n in range(20, 50)]
DAY = 719_163                                         # 1970-01-01
SMALL = dict(
    codes={O[0]: "FIRST", O[1]: 'q"\\\né\U0001F600', O[2]: "", O[3]: "c" * 100},
    links={
        O[0]: [(U[0], DAY + 19_700, 86_399, 999_999_999), (U[1], DAY, 0, 999_999), (U[2], DAY, 0, 1_000_000)],
        O[2]: [(U[3], DAY - 1, 0, 0), (U[4], DAY + 19_701, 1, 0), (U[5], DAY + 19_702, 0, 0)],
        O[3]: [(O[0], DAY + 20_000, 43_200, 5_000_000)],
    },
    cells={
        U[0]: {0: cell(123_456_789, 11, 12_345_678, 1_234_567, 13, 17), 3: cell(1, 2, 3, 4, 5, 6)},
        U[1]: {1: cell(100, 0, 100_000, 50_000)},
        U[2]: {0: cell(99, 0, 1, 2_000_000_000)},
        U[3]: {0: cell((1 << 53) + 1, 0, MASK, MASK - 2047), 2: cell(5, 0, 7, 9)},
        U[4]: {0: cell(volume=1)},
        O[0]: {0: cell(1 << 40, 3, 1, 1), 1: cell(1, 1, 1, 1)},
    },
    known=[*O[:4], U[0]],
    fee_users=[*O[:4], *U[:5]],                        # U[5] is linked and has no row
)
# 25 links reach the long sort. The first token orders them, with ties and zeros.
MANY = dict(
    codes={O[4]: "MANY"},
    links={O[4]: [(user, DAY + n, n, n * 1_000_000) for n, user in enumerate(U[:25])]},
    cells={user: {0: cell(n, 0, n, n * 7 % 5), 1: cell(0, 0, 0, 1000 - n)} for n, user in enumerate(U[:25])},
    known=[O[4]], fee_users=[O[4], *U[:25]],
)
# 65 owners become a B-tree instead of a ring.
WIDE = dict(
    codes={address(n): f"W{n}" for n in range(100, 165)}, links={}, cells={},
    known=[address(n) for n in range(100, 165)], fee_users=[address(n) for n in range(100, 165)],
)
ABSENT = dict(SMALL, known=[O[1], O[2], U[0]])
EMPTY = dict(codes={}, links={}, cells={}, known=[O[0], U[0]], fee_users=[O[0]])
STATES = {"small": SMALL, "many": MANY, "wide": WIDE, "empty": EMPTY}


class State:
    def __init__(self, run, model, entry):
        self.run, self.mem, self.next = run, run.m.memory, BULK
        _, known, self.fees = entry
        run.registry([None])
        decimals = b"".join(bytes(0x49) + bytes([d]) + bytes(TOKEN_ROW - 0x4A) for d in DECIMALS)
        self.words(SPOT + 0x20, self.take(decimals), len(DECIMALS))
        self.words(STATE_HEIGHT, HEIGHT)
        users = b"".join(bytes(0x48) + bytes.fromhex(user) + bytes(4) for user in model["known"])
        self.words(known, self.take(users), len(model["known"]))
        rows = b""
        for user, code in sorted(model["codes"].items()):
            text = code.encode()
            links = b"".join(bytes.fromhex(friend) + moment(*at) for friend, *at in sorted(model["links"].get(user, [])))
            rows += bytes.fromhex(user) + bytes(4) + struct.pack("<3Q", len(text), self.take(text), len(text))
            rows += self.ring(links, LINK_ROW) + struct.pack("<3Q", 3, 4, 5)
        require(len(rows) == REFERRER_ROW * len(model["codes"]), "referrer rows")
        self.mem.put_bytes(D.STATE + self.fees + FEE_REFERRERS, self.ring(rows, REFERRER_ROW))
        self.fee_users(model)

    def words(self, offset, *values):
        self.mem.put_bytes(D.STATE + offset, struct.pack(f"<{len(values)}Q", *values))

    def take(self, data):
        at, self.next = self.next, self.next + (len(data) + 31 & ~15)
        self.mem.put_bytes(at, data)
        return at

    def ring(self, rows, size):
        """A deque whose rows start at slot 1 and wrap."""
        count = len(rows) // size
        if not count:
            return struct.pack("<4Q", 0, 8, 0, 0)
        turned = rows[-size:] + rows[:-size]
        return struct.pack("<4Q", count, self.take(turned), 1 % count, count)

    def fee_users(self, model):
        """The IndexMap at fees +0xb0: its rows, and the hash table of their indices."""
        users, rows = model["fee_users"], b""
        for user in users:
            cells = b"".join(struct.pack("<7Q", token, *c.values()) for token, c in sorted(model["cells"].get(user, {}).items()))
            row = bytes(0xA0) + self.ring(cells, CELL_ROW)
            rows += row + bytes(0xE8 - len(row)) + bytes.fromhex(user) + bytes(4)
        buckets = 256
        control, slots = bytearray(b"\xff" * (buckets + 16)), [0] * buckets
        for index, user in enumerate(users):
            digest = siphash13(bytes.fromhex(user), *KEYS)
            at = digest % buckets
            while control[at] != 0xFF:
                at = (at + 1) % buckets
            control[at], slots[at] = digest >> 57, index
        control[buckets:] = control[:16]
        table = self.take(struct.pack(f"<{buckets}Q", *reversed(slots)) + bytes(control)) + 8 * buckets
        self.words(self.fees + FEE_USERS, len(users), self.take(rows), len(users), table, buckets - 1, 0, len(users), *KEYS)


def save(img, model, path="out.json", height=False, entry=INFO, fail=None, patches=None, seen=None):
    """The calls that leave the function: ('dirs', path), ('write', bytes, path), ('drop',)."""
    run = T.Run(img, patches)
    m, mem, events = run.m, run.m.memory, []
    m.step_limit = 4_000_000
    State(run, model, entry)
    mem.write(FAILURE, 8, FAILURE + 8)               # an error report: a pointer to its table
    mem.write(FAILURE + 8, 8, FAKE_DROP)
    mem.put_bytes(WORKER, bytes(0x400))              # a worker, its registry and no threads
    mem.write(WORKER, 8, WORKER)
    mem.write(WORKER + 0x110, 8, WORKER)

    def text(at, size):
        return mem.bytes_at(m.regs[at], m.regs[size])

    def ensure_dirs(m):
        events.append(("dirs", text(X.RDI, X.RSI).decode()))
        m.regs[X.RAX] = FAILURE if fail == "dirs" else 0

    def write(m):
        events.append(("write", bytes(text(X.RDI, X.RSI)), text(X.RDX, X.RCX).decode()))
        m.regs[X.RAX] = FAILURE if fail == "write" else 0

    def memcmp(m):
        a, b = text(X.RDI, X.RDX), text(X.RSI, X.RDX)
        m.regs[X.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF

    def drop(m):
        require(m.regs[X.RDI] == FAILURE, "dropped report")
        events.append(("drop",))

    def tls(m):
        m.regs[X.RAX] = WORKER

    def bounds(m):
        raise T.P.PanicCalled(f"bounds panic at Location {m.regs[X.RDI]:#x}")

    hooks = {ENSURE_DIRS: ensure_dirs, WRITE: write, TLS: tls, BOUNDS: bounds}
    for target, hook in hooks.items():
        m.calls[target] = m.slots[target] = hook
    m.real = m.real - set(hooks)
    mem.statics[MEMCMP_SLOT] = FAKE_MEMCMP
    m.slots[FAKE_MEMCMP], m.slots[FAKE_DROP] = memcmp, drop
    mem.put_bytes(REQUEST, struct.pack("<3Q", (1 << 63) + 1, 0, 0))     # referrerStates
    mem.put_bytes(PATH, path.encode())
    m.run(entry[0], {X.RDI: REQUEST, X.RSI: D.STATE, X.RDX: PATH, X.RCX: len(path), X.R8: int(height)})
    require(not run.heap.live, "every block is freed")
    if seen is not None:
        seen.update(m.seen)
    return events


def vectors(img, seen):
    cases = []
    for name, model in STATES.items():
        for path, height in itertools.product(("out.json", "out.rmp"), (False, True)):
            events = save(img, model, path, height, seen=seen)
            require([e[0] for e in events] == ["dirs", "write"] and events[1][2] == path, "one file")
            # The command never asks for the height, but its function takes the same flag.
            require(save(img, model, path, height, COMMAND, seen=seen) == events, "0x273bb10 makes the same file")
            data = events[1][1]
            body = {"json": data.decode()} if path.endswith("json") else {"rmp": data.hex()}
            cases.append(dict(state=name, height=height, **body))
    return dict(height=HEIGHT, decimals=DECIMALS, states=STATES, cases=cases)


def rows(img, model, **kw):
    return json.loads(save(img, model, **kw)[1][1])


def main():
    img = X.load_image()
    seen = set()
    got = vectors(img, seen)
    text = json.dumps(got, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    target = HERE / "vectors.json"
    if "--write" in sys.argv[1:]:
        target.write_text(text)
    require(target.read_text() == text, "vectors.json")
    print(f"node #115 {X.SHA256}")
    print(f"{len(got['cases'])} files of {len(STATES)} states equal vectors.json, from 0x273bd20 and from 0x273bb10")
    small = rows(img, SMALL)
    require([owner for owner, _ in small] == ["0x" + owner for owner in sorted(SMALL["codes"])], "owners by address")
    linked = [row["user"] for _, state in small for row in state["data"]["referralStates"]]
    require("0x" + U[5] in "".join("0x" + f[0] for links in SMALL["links"].values() for f in links), "U[5] is linked")
    require("0x" + U[5] not in linked and len(linked) == 6, "a linked user without a fee row is left out")
    counts = [(state["data"]["nReferrals"], len(state["data"]["referralStates"])) for _, state in small]
    print("nReferrals and rows by owner:", *counts)
    many = rows(img, MANY)[0][1]["data"]["referralStates"]
    order = [(-float(row["cumRewardedFeesSinceReferred"]), row["user"]) for row in many]
    require(order == sorted(order), "rows by the second amount, largest first, ties by address")
    print(f"{len(many)} rows: cumRewardedFeesSinceReferred descending, ties by address")
    left = [owner for owner, _ in rows(img, ABSENT)]
    require(left == ["0x" + owner for owner in sorted(set(ABSENT["known"]) & set(ABSENT["codes"]))], "unknown owners")
    print(f"owners that the user table of the state lacks are left out: {len(small)} -> {len(left)}")
    require(save(img, SMALL, "/dev/null") == [], "discard")
    print("path /dev/null: no call")
    for fail, want in (("dirs", ["dirs", "drop"]), ("write", ["dirs", "write", "drop"])):
        for entry, height in itertools.product((INFO, COMMAND), (False, True)):
            require([e[0] for e in save(img, SMALL, height=height, entry=entry, fail=fail)] == want, "failure events")
        print(f"{'ensure_dirs' if fail == 'dirs' else 'file write'} fails: {' -> '.join(want)}, returns")
    try:
        save(img, dict(SMALL, cells={U[0]: {len(DECIMALS): cell(1)}}))
        raise SystemExit("FAILED: token bound")
    except T.P.PanicCalled as error:
        print(f"a fee cell of a token that is not listed: {error}")
    starts = sorted({img.fde(va)[0] for va in seen})
    print(f"interpreted: {len(seen)} instructions of {len(starts)} functions")
    print(" ".join(f"{va:#x}" for va in starts))
    # One-byte changes to the target, in the interpreter only.
    whole = save(img, SMALL)
    for va, byte, label in (
            (0x2F1028C, 0x10, "0x2f10288 cell word +0x18 -> +0x10"),
            (0x2F1053F, 0xC6, "0x2f1053e days before 1970 less one: every timeJoined a day later"),
            (0x2EDA266, 0x72, "0x2eda266 jae -> jb: rows by the smallest amount first"),
            (0x24E5A30, 0x85, "0x24e5a2f je -> jne: the users that are no owners")):
        old = img.blob[img.offset(va)]
        require(old != byte, "a change")
        try:
            same = save(img, SMALL, patches={va: byte}) == whole
        except (SystemExit, X.Halt, X.Panicked, X.EvidenceError, T.P.PanicCalled):
            same = False
        require(not same, label)
        print(f"rejected: {label}")


if __name__ == "__main__":
    main()
