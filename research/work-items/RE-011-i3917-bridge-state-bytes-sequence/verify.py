#!/usr/bin/env python3
"""RE-011 #3917: the serialized #115 Bridge2 state after every step of deposits, votes, epochs and statistics.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Every scenario runs on
one native Bridge2 image. After each step the state serializer 0x44d2370 runs on that same image, so the bytes hold
every member of the state in the order #115 keeps it. The steps of RE-011-i3917-bridge-joint-sequence are reused and
four are added:

    member vote      0x44d6400 + 0x44d6680 with a voter of the member set
    fraction         member fraction stored at +0x50, then 0x36879a0 -> 0x3d5e200 -> 0x44d6680 per decided deposit
                     (what the dispatcher 0x54cae80 does for selector 0)
    delay            the f64 at +0x1c0 (0x28cf26b stores it)
    settle           a statistics twin, 0x5afedf0 or 0x5aff7c0, with all its callees: pop 0x57f2610, signers 0x53758a0

    python3 research/work-items/RE-011-i3917-bridge-state-bytes-sequence/verify.py [--write]
"""

import argparse
import concurrent.futures
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


J = load("joint_sequence", "RE-011-i3917-bridge-joint-sequence")
P = load("dvp_rmp", "RE-011-i3917-bridge-dvp-rmp")            # chrono packed dates
S, W, V = J.S, J.W, J.V

from x86_115 import HEAP_BASE, R8, RAX, RCX, RDI, RDX, RSI, load_image  # noqa: E402

BRIDGE, HISTORY, OUT = V.BRIDGE, V.HISTORY, V.OUT
SERIALIZER, SERIALIZED = 0x44D2370, 0x8000000000000004
SCAN, SCAN_MAP, FINISH, POP = 0x36879A0, 0x3D5E200, 0x44D6680, 0x57F2610
TWINS = ((0x5AFEDF0, 0x14D8), (0x5AFF7C0, 0x968))
CTX, SER, VEC, ITER, USER_ROW = (HEAP_BASE + at for at in (0xB000, 0xA000, 0xA100, 0xA200, 0xA300))
RING, POPPED = HEAP_BASE + 0xA400, HEAP_BASE + 0xA500
USED = 1000                                                   # the user counter that a settled vote lowers by two
MAX = (0x7FFFD6DE, 86399, 999_999_999)                        # NaiveDateTime::MAX, .rodata 0x4679d0


def at(day, secs=0, nanos=0, month=12, year=2025):
    packed = P.pack_date(year, month, day)
    return packed - (packed >> 31 << 32), secs, nanos


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Native(J.Joint):
    def __init__(self, image, relative, history, selected, members, twin, patches=None):
        super().__init__(image, relative, history, selected, patches)
        self.twin, table = TWINS[twin]
        self.mem.put_bytes(CTX, bytes(0x1600))
        # One user: the row is 0x60 bytes, the counter at +0x10 and the address at +0x48.
        self.mem.put_bytes(CTX + table, struct.pack("<QQQ", 1, USER_ROW, 1))
        self.mem.put_bytes(USER_ROW, bytes(0x60))
        self.mem.write(USER_ROW + 0x10, 8, USED)
        self.mem.put_bytes(USER_ROW + 0x48, V.address(34))
        for ring in (0x18, 0x80, 0xB8, 0xF0, 0x128):          # empty tracker names
            self.mem.write(BRIDGE + ring + 8, 8, 1)
        self.mem.write(BRIDGE + 0x188, 8, 8)
        self.set_members(members)

    def set_members(self, members):
        mem = self.mem
        mem.put_bytes(V.LEAF, bytes(0x200))
        for index, member in enumerate(sorted(members)):
            mem.put_bytes(V.LEAF + 8 + 20 * index, V.address(member))
        mem.write(V.LEAF + 0xE6, 2, len(members))
        mem.put_bytes(V.MEMBERS, struct.pack("<QQQ", V.LEAF if members else 0, 0, len(members)))
        self.members = set(members)

    def run_step(self, step):
        kind, args, mem, m = step[0], step[1:], self.mem, self.m
        if kind == "vote":
            who, event, usd, user, time = args
            result, decided, credited = self.vote(who[0], int(who[1:]), event, usd, user, time)
            return result if decided == "-" else "%s:%s:%s" % (result, decided, credited)
        if kind == "members":
            self.set_members(args[0])
            return "ok"
        if kind == "delay":
            mem.write(BRIDGE + 0x1C0, 8, f64(args[0]))
            return "ok"
        if kind == "fraction":
            mem.write(BRIDGE + 0x50, 8, f64(args[0]))
            mem.write(BRIDGE + 0x58, 8, f64(args[1]))
            mem.put_bytes(V.TIME, struct.pack("<iII", *args[2]))
            m.run(SCAN, {RDI: OUT, RSI: BRIDGE + 0x18, RDX: HISTORY, RCX: V.MEMBERS_REF})
            cap, rows, count = struct.unpack("<QQQ", mem.bytes_at(OUT, 24))
            mem.put_bytes(ITER, struct.pack("<QQQQ", rows, rows, cap, rows + 0xA0 * count))
            m.run(SCAN_MAP, {RDI: OUT, RSI: ITER})
            _, rows, count = struct.unpack("<QQQ", mem.bytes_at(OUT, 24))
            told = []
            for row in range(rows, rows + 0x60 * count, 0x60):
                if mem.read(row + 0x38, 1) == V.NONE_TAG:
                    break
                block, _, log_index = struct.unpack("<QQQ", mem.bytes_at(row, 24))
                usd, user = mem.read(row + 0x40, 8), mem.read(row + 0x48, 1)
                credited = m.run(FINISH, {RDI: BRIDGE, RSI: row, RDX: row + 0x40, RCX: V.TIME}) & 0xFF
                told.append("%d.%d:%d:%d:%d" % (block, log_index, usd, user, credited))
            return ",".join(told) or "ok"
        if kind == "settle":
            mem.put_bytes(V.TIME, struct.pack("<iII", *args[0]))
            m.run(self.twin, {RDI: BRIDGE, RSI: V.TIME, RDX: V.MEMBERS_REF, RCX: CTX})
            return "used:%d" % mem.read(USER_ROW + 0x10, 8)
        return self.run(step)

    def serialized(self, named):
        mem, keep = self.mem, self.next
        state = mem.bytes_at(BRIDGE, 0x1F0)
        self.alloc_at(VEC, 256)
        mem.put_bytes(SER, struct.pack("<QHBBB", VEC, 1024, 0, named, 0) + bytes(3))
        self.m.run(SERIALIZER, {RDI: OUT, RSI: BRIDGE, RDX: SER})
        if mem.read(OUT, 8) != SERIALIZED or mem.bytes_at(BRIDGE, 0x1F0) != state:
            raise V.Failure("serializer result")
        _, pointer, length = struct.unpack("<QQQ", mem.bytes_at(VEC, 24))
        out = mem.bytes_at(pointer, length)
        self.next = keep                                      # nothing the serializer allocated is kept
        return out

    def alloc_at(self, vec, size):
        self.m.regs[RDI] = size
        self.alloc(self.m)
        self.mem.put_bytes(vec, struct.pack("<QQQ", size, self.m.regs[RAX], 0))


FULL, USER, OTHER = 6_000_000, 0x42, 0x41
A, B, C, D, E = J.A, J.B, J.C, J.D, J.E
PLAIN = {7: A, 8: B, 9: C}
T = [at(19, 86399, 750_000_000), at(20), at(20, 1), at(20, 60, 5), at(31, 7, 9)]


def event(block=100, word=5, log_index=0, byte=0x44):
    return block, word, log_index, byte, 0


def votes(voters, ev=event(), usd=FULL, user=USER, time=T[0]):
    return [("vote", who, ev, usd, user, time) for who in voters.split()]


def scenarios():
    """Yield (name, history, selected epoch, members, twin, steps)."""
    three = (33, 34, 35)
    for twin in (0, 1):
        yield "deposit_until_settled_%d" % twin, PLAIN, 7, three, twin, (
            [("delay", 0.5)] + votes("M33 M34 V1 V2 V3") + votes("M35", usd=FULL + 1) + votes("M35")
            + [("settle", T[0]), ("settle", (T[1][0], 0, 249_999_999)), ("settle", (T[1][0], 0, 250_000_000))]
            + votes("V1 M33")                                 # the event is no longer known: 0x2e
            + votes("M35 V1 V2 V3", event(log_index=1), 4_999_999, time=T[1]) + [("settle", T[2])]
            + [("members", (34, 36))] + votes("V1 V2 V3 M36 M34", event(log_index=2), time=T[2])
            + [("settle", T[2]), ("settle", T[3]), ("members", ()), ("settle", T[3])])
    yield "joint_with_everything", PLAIN, 7, three, 0, (
        [("delay", 60.0)] + votes("V1 V2 M33 V3") + [J.opened(), J.wsign(1, recovered=2), J.wsign(1), J.wsign(2)]
        + [("round", 8)] + [J.vsign(v, 8, B) for v in (1, 2, 3)] + [J.vfinal(v, 8, B) for v in (1, 2, 3)]
        + [J.wsign(4), J.wsign(1, byte=9)] + [J.wfinal(v, time=T[1]) for v in (3, 1, 2, 4)]
        + votes("V4 M34 V2", event(log_index=1), time=T[1])
        + [("settle", T[2]), ("round", 9), ("prune", T[0]), ("settle", T[3]), ("prune", T[1]), ("settle", T[4])]
        + votes("V4", event(block=101), time=T[4]))
    # Reports that agree already are decided by the fraction step, also at or below the pruned block.
    yield "fraction_decides", PLAIN, 7, three, 1, (
        [("fraction", 0.5, 1.0, T[0])] + votes("V1 V2 V3 M33", event(block=101))
        + votes("V1 V2 V3", event(block=100, log_index=3)) + votes("V1 V2 V3", event(block=102), 4_999_999)
        + votes("M33 M34 V1 V2 V3", event(block=100), time=T[0]) + [("prune", T[0])]
        + votes("M34", event(block=100, log_index=3)) + [("fraction", 0.25, 0.75, T[1])]
        + [("fraction", 0.0, 0.0, T[2])] + votes("V1", event(block=101)) + votes("M34", event(block=102), 4_999_999)
        + [("settle", T[2]), ("prune", T[1]), ("fraction", -0.0, 0.0, T[3])])
    yield "keys_in_order", PLAIN, 7, three, 0, [
        step for index, ev in enumerate((
            event(100, 6, 0, 0x44), event(100, 5, 9, 0x44), event(100, 5, 1, 0x45), event(100, 5, 1, 0x43),
            event(99, 9, 9, 0x99), event(101, 1, 1, 1), event(256, 0, 0, 0)))
        for step in votes("V1 V2", ev, time=T[index % 3]) + votes("V3 M34", ev, 7 * index, OTHER)
        + votes("V3", ev, time=T[index % 3])] + [
        J.opened(user, dest, usd, nonce) for user, dest, usd, nonce in (
            (0x42, D, 9, 256), (0x42, D, 8, 1), (0x41, E, 7, 300), (0x43, E, 6, 0), (0x42, E, 5, 255))] + [
        step for nonce, user, dest, usd in ((255, 0x42, E, 5), (300, 0x41, E, 7), (0, 0x43, E, 6), (256, 0x42, D, 9))
        for step in [J.wsign(2, user, dest, usd, nonce), J.wsign(1, user, dest, usd, nonce),
                     J.wfinal(3, user, dest, usd, nonce, 0x72, T[0]), J.wfinal(1, user, dest, usd, nonce, 0x71, T[0]),
                     J.wfinal(2, user, dest, usd, nonce, 0x72, T[1]), J.wfinal(1, user, dest, usd, nonce, 0x72, T[2])]
    ] + [("settle", T[4])]
    # Every keyed member and the ring past the size at which #115 turns a flat map into a tree, and back.
    many, wide = {7: ((1, 1, 11),), 200: C}, range(40)
    yield "maps_grow_and_shrink", many, 7, three, 1, (
        [("delay", 3.0)] + [step for n in wide for step in votes(
            "V1", event(1000 + n * 7 % 40, n % 3, n, n + 1), FULL + n, 1 + n * 11 % 40, at(20, n))]
        + [step for n in wide for step in votes("M33 M34", event(2000 + n * 3 % 40, 1, n, n + 1), time=at(20, n))]
        + [J.opened(1 + n * 9 % 40, D, 100 + n, n % 5) for n in wide]
        + [J.wsign(1, 1 + n * 9 % 40, D, 100 + n, n % 5) for n in wide]
        + [J.wfinal(1, 1 + n * 9 % 40, D, 100 + n, n % 5, time=at(20, n)) for n in wide]
        + [("round", 100 + n * 7 % 40) for n in wide]
        + [("settle", at(20, 10)), ("prune", at(20, 5)), ("settle", at(20, 38)), ("prune", at(20, 36)),
           ("settle", at(21)), ("prune", at(21))])
    state = 0x3917A
    for index in range(24):
        history = {7: A, 8: B, 9: C, 10: (A, B, C)[index % 3]}
        members = set((33, 34, 35, 36)[:index % 5])
        steps, open_rows, clock = [("delay", (0.0, 0.5, 2.0, 86400.25)[index % 4])], set(), 86390 * 10 ** 9
        for _ in range(48):
            picks = []
            for _ in range(7):
                state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
                picks.append(state >> 40)
            clock += picks[6] % 1_500_000_000
            seconds, nanos = divmod(clock, 10 ** 9)
            now = at(19 + seconds // 86400, seconds % 86400, nanos)
            kind, voter, nonce = picks[0] % 20, picks[1] % 7 + 1, picks[2] % 2 + 1
            epoch = (8, 8, 9, 10)[picks[4] % 4]
            trio = (voter, voter % 7 + 1, (voter + 1) % 7 + 1)
            if kind < 7:
                ev = event(100 + picks[2] % 3, 5 - picks[3] % 2, picks[2] // 3 % 2)
                usd, user = (FULL, FULL, FULL, 4_999_999)[picks[5] % 4], (USER, USER, OTHER)[picks[5] // 4 % 3]
                who = ["V%d" % v for v in trio] + ["M%d" % (33 + picks[1] // 7 % 4)]
                steps.extend(votes(" ".join(who[picks[3] // 2 % 3:]), ev, usd, user, now))
            elif kind == 7:
                if nonce not in open_rows:
                    open_rows.add(nonce)
                    steps.append(J.opened(nonce=nonce))
            elif kind < 10:
                steps.append(J.wsign(voter, nonce=nonce, byte=picks[5] % 250 + 1))
            elif kind < 11:
                steps.extend(J.wfinal(v, nonce=nonce, time=now) for v in trio)
            elif kind < 12:
                steps.append(("round", epoch))
            elif kind < 14:
                steps.append(J.vsign(voter, epoch, history[epoch], byte=picks[5] % 250 + 1))
            elif kind < 15:
                steps.extend(J.vfinal(v, epoch, history[epoch]) for v in trio)
            elif kind < 16:
                steps.append(("prune", now if picks[5] % 2 else T[0]))
            elif kind < 17:
                members ^= {33 + picks[5] % 4}
                steps.append(("members", tuple(sorted(members))))
            elif kind < 18:
                steps.append(("fraction", (0.0, 0.25, 0.5, 0.7)[picks[5] % 4], 1.0, now))
            else:
                steps.append(("settle", now))
        yield "mixed_%02d" % index, history, 7, tuple((33, 34, 35, 36)[:index % 5]), index % 2, steps


COLUMNS = ("scenario", "history", "selected", "members", "step", "result", "selected_after", "kept_front", "kept_back",
           "changed")


def shown(value):
    if isinstance(value, float):
        return "%016x" % f64(value)
    if isinstance(value, tuple) and value and isinstance(value[0], tuple):
        return S.member_text(value)
    if isinstance(value, tuple):
        return "/".join(map(str, value)) or "-"
    return str(value)


def difference(before, after):
    """(kept front, kept back, bytes between): `after` is before[:front] + bytes + before[len(before) - back:]."""
    limit, front = min(len(before), len(after)), 0
    while front < limit and before[front] == after[front]:
        front += 1
    back = 0
    while back < limit - front and before[-1 - back] == after[-1 - back]:
        back += 1
    return str(front), str(back), after[front:len(after) - back].hex() or "-"


def rows(image, relative, patches=None, only=None, seen=None):
    out = []
    for name, history, selected, members, twin, steps in scenarios():
        if only and name != only:
            continue
        told = " ".join("%d=%s" % (epoch, ",".join("%d:%d:%d" % row for row in rows_) or "-")
                        for epoch, rows_ in sorted(history.items()))
        native = Native(image, relative, history, selected, members, twin, patches)
        head = name, told, str(selected), ",".join(map(str, members)) or "-"
        before, open_rows = native.serialized(1), set()
        out.append("\t".join(head + ("start", "ok", str(selected)) + difference(b"", before)))
        for step in steps:
            if step[0] == "open":                             # withdraw3 never opens a request twice
                if (step[1], step[4]) in open_rows:
                    continue
                open_rows.add((step[1], step[4]))
            result = native.run_step(step)
            after = native.serialized(1)
            if result.startswith("decided"):
                open_rows.discard((step[2], step[5]))
            if result.startswith("0x") and after != before:
                raise V.Failure("%s: a refused step changed the state" % name)
            out.append("\t".join(head + (" ".join(map(shown, step)), result, str(native.mem.read(HISTORY + 0x58, 8)))
                                 + difference(before, after)))
            before = after
        out.append("\t".join(head + ("compact", "ok", str(native.mem.read(HISTORY + 0x58, 8)))
                             + difference(before, native.serialized(0))))
        if seen is not None:
            seen |= native.m.seen
    return out


def maturity(image, relative, patches=None):
    """0x57f2610 alone: is a record of `time` taken at `now` with this delay?"""
    out = ["time\tdelay\tnow\ttaken"]
    native = Native(image, relative, PLAIN, 7, (), 0, patches)
    times = [at(19, 86399, 750_000_000), at(31, 86399, 999_999_999), at(28, 5, 0, 2, 2024), at(28, 5, 0, 2, 2023),
             at(31, 86399, 1_500_000_000), at(1, 0, 0, 1, 1970), at(31, 0, 0, 12, 1999), at(31, 1, 1, 12, 1899),
             at(1, 0, 0, 1, -5), MAX, at(30, 86399, 1_999_999_999, 6, 2016)]
    delays = [0.0, -0.0, 0.25, 0.5, 1e-9, 5e-10, 5.000000001e-10, 2.5e-9, 0.1, 1.0, 0.9999999999, 1.0000000005, 86400.0,
              86399.999999999, 172800.5, 31622400.0, 9.2e9, 9223372036.854774, 9223372036.854776, 1e10, 1e19, 1e20, 1e302,
              1e303, 1.7e308, float("inf"), float("nan"), -1.0, -1e-12, -1e300, float("-inf"), 5e-324]
    for time in times:
        for delay in delays:
            due = deadline(time, delay)
            nows = {due, time}
            days, secs, nanos = due
            nows.add((days, secs, nanos - 1) if nanos else (days, secs - 1, 999_999_999) if secs else (days - 16, 86399, 0))
            for now in sorted(nows):
                mem = native.mem
                mem.put_bytes(RING, struct.pack("<iII", *time) + bytes(4) + V.event_bytes(event()))
                mem.put_bytes(BRIDGE + 0x60, struct.pack("<QQQQ", 1, RING, 0, 1))
                mem.write(BRIDGE + 0x1C0, 8, f64(delay))
                mem.put_bytes(V.TIME, struct.pack("<iII", *now))
                native.m.run(POP, {RDI: POPPED, RSI: BRIDGE + 0x60, RDX: BRIDGE + 0x1C0, RCX: V.TIME})
                taken = mem.read(POPPED + 0x48, 1) != V.NONE_TAG
                if taken != (mem.read(BRIDGE + 0x78, 8) == 0):
                    raise V.Failure("record returned and kept")
                out.append("%s\t%016x\t%s\t%d" % (shown(time), f64(delay), shown(now), taken))
    return out


def deadline(time, delay):
    """Expected first time at which the record is due; only used to pick the times that are asked."""
    if delay != delay or delay <= 0 or delay * 1e6 == float("inf"):
        nanos = 0
    else:
        whole = int(delay)
        nanos = min(whole * 10 ** 9 + round((delay - whole) * 1e9), (1 << 63) - 1)
    packed, secs, frac = time
    leap = frac >= 10 ** 9 and nanos < 2 * 10 ** 9 - frac
    if leap:
        return packed, secs, frac + nanos
    if frac >= 10 ** 9:
        frac -= 10 ** 9
    total = secs * 10 ** 9 + frac + nanos
    days, rest = divmod(total, 86400 * 10 ** 9)
    year, ordinal = packed >> 13, (packed >> 4 & 0x1FF) + days
    while ordinal > (366 if P.leap(year) else 365):
        ordinal -= 366 if P.leap(year) else 365
        year += 1
    if year > 262142:
        return MAX
    flags = P.pack_date(year, 1, 1) & 15
    return year << 13 | ordinal << 4 | flags, rest // 10 ** 9, rest % 10 ** 9


# (name, address, original bytes, patched bytes, scenario): each patch must change the table of the scenario.
CONTROLS = (
    ("ring append lost", 0x44D68C2, "01", "00", "deposit_until_settled_0"),
    ("pruned block credited", 0x44D6922, "7615", "9090", "fraction_decides"),
    ("minimum ignored", 0x44D6935, "7374", "eb74", "deposit_until_settled_0"),
    ("strict maturity", 0x57F27A8, "77", "73", "deposit_until_settled_0"),
    ("quorum tie", 0x422E25F, "92", "96", "mixed_01"),
    ("dvpd read from +0x1c8", 0x44D25D5, "c0", "c8", "joint_with_everything"),
)
FDES = (SERIALIZER, SCAN, SCAN_MAP, FINISH, POP, 0x53758A0, 0x4DE0010, 0x4DC7930, 0x4DA4470, 0x15ED960, 0x162A9A0,
        0x16290D0, TWINS[0][0], TWINS[1][0], 0x36CA5B0, 0x44D6400, 0x44D83F0, 0x44D7210, 0x44D7B10, 0x3688F90,
        0x44D69F0, 0x44D7F10, 0x44D7860)


IMAGE = load_image()
RELATIVE = IMAGE.relative()


def work(job):
    """One scenario, clean or with a patch, in a worker process."""
    name, patches = job
    if name == "maturity":
        return maturity(IMAGE, RELATIVE), set()
    seen = set()
    return rows(IMAGE, RELATIVE, patches, name, seen), seen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image, names = IMAGE, [scenario[0] for scenario in scenarios()]
    jobs = [(name, None) for name in names] + [("maturity", None)]
    for name, where, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(where)
        if image.blob[offset:offset + len(old)] != old:
            raise V.Failure("%s: bytes at %#x are %s" % (name, where, image.blob[offset:offset + len(old)].hex()))
        jobs.append((scenario, {where + i: byte for i, byte in enumerate(new)}))
    with concurrent.futures.ProcessPoolExecutor(8) as pool:
        done = list(pool.map(work, jobs))
    clean, (due, _), patched = done[:len(names)], done[len(names)], done[len(names) + 1:]
    table = ["\t".join(COLUMNS)] + [row for part, _ in clean for row in part]
    seen = set().union(*(part for _, part in clean))
    for path, lines in ((HERE / "oracle.tsv", table), (HERE / "maturity.tsv", due)):
        text = "\n".join(lines) + "\n"
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            raise SystemExit("%s differs from the interpreted target bytes" % path.name)
        print(path.name, "rows", len(lines) - 1, "sha256", hashlib.sha256(text.encode()).hexdigest())
    kinds = {}
    for row in table[1:]:
        kind = row.split("\t")[4].split(" ")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    print("%d scenarios: %s" % (len({row.split("\t")[0] for row in table[1:]}),
                                " ".join("%s=%d" % item for item in sorted(kinds.items()))))
    print("maturity: %d of %d records taken" % (sum(row.endswith("\t1") for row in due), len(due) - 1))
    for start in FDES:
        _, end = image.exact_fde(start)
        if start not in seen:
            raise V.Failure("%#x was not reached" % start)
        print("reached %#x..%#x: %d instructions" % (start, end, sum(start <= pc < end for pc in seen)))
    for (name, _, _, _, scenario), (rows_, _) in zip(CONTROLS, patched):
        if rows_ == clean[names.index(scenario)][0]:
            raise V.Failure("patch had no effect: " + name)
        print("control %s changes %s" % (name, scenario))
    print("%d/%d byte patches change the result" % (len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()
