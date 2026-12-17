#!/usr/bin/env python3
"""RE-011 #3929: interpreted replay of the node #115 Bridge2 deposit vote.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each scenario
starts from an empty Bridge2 image and sends a sequence of votes through the target bytes of

    0x36ca5b0  signer -> validator key (handler 0x283cc50 only)
    0x44d6400  Bridge2 deposit vote
    0x44d6680  Bridge2 finished deposit, when the vote returned a decided deposit

in the order and with the arguments of the handlers 0x283cc50 (validators) and 0x285eb90 (members). All callees
run from target bytes except allocation, memcpy/memmove/memcmp, and the error-record drop, log and report
routines, which are stubbed. The state is read back from the maps the native code built.

Without --write the derived table must equal oracle.tsv. src/bridge/tests/deposit_votes_emulated.rs runs the Rust
model on the same scenarios and compares every row.

    python3 research/work-items/RE-011-node115-bridge-deposit-votes/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, HEAP_SIZE, R8, R9, RAX, RCX, RDI, RDX, RSI, Halt, Machine, load_image,
)

ORACLE = HERE / "oracle.tsv"
SIGNER_FN, VOTE_FN, FINISH_FN = 0x36CA5B0, 0x44D6400, 0x44D6680
OK_WORD, NONE_TAG, NICHE = 0x1A2, 6, 1 << 63
LIMIT = 0x0CCCCCCCCCCCCCCC

BRIDGE, HISTORY, MEMBERS = HEAP_BASE + 0x1000, HEAP_BASE + 0x2000, HEAP_BASE + 0x2100
EPOCHS, ROWS, STAKES = HEAP_BASE + 0x3000, HEAP_BASE + 0x4000, HEAP_BASE + 0x6000
LEAF, ACTION, SIGNER = HEAP_BASE + 0x7000, HEAP_BASE + 0x8000, HEAP_BASE + 0x8100
TIME, MEMBERS_REF, TIME_REF = HEAP_BASE + 0x8200, HEAP_BASE + 0x8300, HEAP_BASE + 0x8310
VOTER, OUT, KEY = HEAP_BASE + 0x8400, HEAP_BASE + 0x8500, HEAP_BASE + 0x8600
ARENA, ARENA_END = HEAP_BASE + 0x10000, HEAP_BASE + HEAP_SIZE

SLOT_MEMCMP, SLOT_MEMCPY, SLOT_MEMMOVE = 0x64DFB50, 0x64DF508, 0x64DF568
MEMCMP, MEMCPY, MEMMOVE = 0x7700000001, 0x7700000002, 0x7700000003      # stand-ins for libc addresses
SLOT_ALLOC, SLOT_DEALLOC = 0x64DF480, 0x64DF4A0
SLOT_REPORT = 0x64E4EA8          # overflow report called by 0x44d6680 before it saturates
LAZY_ONCE = 0x64F01D8            # Once state read at 0x44d6924; 0 is the completed state
ERROR_LOG = 0x36DAE30            # takes a u16 error record; its result is not used by the vote
ERROR_DROP = 0x36D69C0
REALLOC = 0x635A7A0              # _rjem_realloc(pointer, size)


class Failure(Exception):
    pass


class AllBut:
    """Every direct callee is interpreted unless it has a hook."""

    def __init__(self, hooks):
        self.hooks = hooks

    def __contains__(self, target):
        return target not in self.hooks and 0x1419300 <= target < 0x63F1140


def address(index):
    return bytes([index]) * 20


def key(index):
    return bytes([0x80 + index]) * 32


def event_bytes(event):
    block, word, log_index, hash_byte, tag = event
    return struct.pack("<QQQ", block, word, log_index) + bytes([hash_byte]) * 32 + bytes([tag]) + bytes(7)


class Bridge:
    """One native Bridge2 image and the arguments its handlers pass."""

    def __init__(self, image, relative, powers, members, fraction, patches=None):
        self.m = Machine(image, patches)
        self.m.step_limit = 5_000_000
        self.mem = self.m.memory
        self.mem.reset()
        self.next = ARENA
        self.sizes = {}
        self.log = []
        self.m.calls = {ERROR_LOG: self.error_log, ERROR_DROP: lambda m: self.log.append("drop")}
        self.m.calls[relative[SLOT_ALLOC]] = self.alloc
        self.m.calls[relative[SLOT_DEALLOC]] = lambda m: None
        self.m.calls[REALLOC] = self.realloc
        self.m.calls[relative[SLOT_REPORT]] = lambda m: self.log.append("report")
        self.m.real = AllBut(self.m.calls)
        for slot in relative:
            self.mem.statics[slot] = relative[slot]
        self.mem.statics.update({SLOT_MEMCMP: MEMCMP, SLOT_MEMCPY: MEMCPY, SLOT_MEMMOVE: MEMMOVE})
        self.mem.statics[LAZY_ONCE] = 0
        self.m.slots = {MEMCMP: self.memcmp, MEMCPY: self.memcpy, MEMMOVE: self.memcpy, **self.m.calls}
        put, word = self.mem.put_bytes, self.mem.write
        put(BRIDGE, bytes(0x1F0))
        for ring in (0x30, 0x60, 0x160):           # empty flat maps and the event ring
            word(BRIDGE + ring + 8, 8, 0x10)
        put(BRIDGE + 0x50, struct.pack("<d", fraction))
        # History: one epoch row {epoch, map of validators}; validator row 0x68 {key, stake map, signer}.
        put(HISTORY, struct.pack("<QQQQ", 1, EPOCHS, 0, 1) + bytes(0x80))
        word(HISTORY + 0x58, 8, 7)
        self.set_powers(powers)
        put(EPOCHS, struct.pack("<QQQQQ", 7, max(len(powers), 1), ROWS, 0, len(powers)) + bytes(0x10))
        # Members: one leaf of a BTreeSet<[u8; 20]>.
        put(LEAF, bytes(0x200))
        for index, member in enumerate(sorted(members)):
            put(LEAF + 8 + 20 * index, address(member))
        word(LEAF + 0xE6, 2, len(members))
        put(MEMBERS, struct.pack("<QQQ", LEAF if members else 0, 0, len(members)))
        word(MEMBERS_REF, 8, MEMBERS)
        self.members = set(members)

    def set_powers(self, powers):
        for index, power in enumerate(powers):
            stake = STAKES + 0x20 * index
            self.mem.put_bytes(stake, address(0x70) + bytes(4) + struct.pack("<Q", power))
            self.mem.put_bytes(ROWS + 0x68 * index, key(index + 1) + struct.pack("<QQQQ", 1, stake, 0, 1)
                               + address(index + 1) + bytes(0x14))

    def error_log(self, m):
        self.log.append("error:%#x" % self.mem.read(m.regs[RDI], 2))

    def memcmp(self, m):
        size = m.regs[RDX]
        left, right = self.mem.bytes_at(m.regs[RDI], size), self.mem.bytes_at(m.regs[RSI], size)
        m.regs[RAX] = ((left > right) - (left < right)) & 0xFFFFFFFF

    def memcpy(self, m):
        self.mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
        m.regs[RAX] = m.regs[RDI]

    def alloc(self, m):
        size = m.regs[RDI]
        at = (self.next + 15) & ~15
        if at + size > ARENA_END:
            raise Failure("arena exhausted")
        self.next = at + size
        self.sizes[at] = size
        m.regs[RAX] = at

    def realloc(self, m):
        old, size = m.regs[RDI], m.regs[RSI]
        m.regs[RDI] = size
        self.alloc(m)
        self.mem.copy(m.regs[RAX], old, min(size, self.sizes[old]))

    def vote(self, kind, voter, event, usd, user, time):
        mem, m = self.mem, self.m
        self.log = []
        mem.put_bytes(TIME, struct.pack("<iII", *time))
        if kind == "V":                              # 0x283cc67..0x283ccd5
            mem.put_bytes(SIGNER, address(voter))
            m.run(SIGNER_FN, {RDI: KEY, RSI: HISTORY, RDX: SIGNER, RCX: mem.read(HISTORY + 0x58, 8)})
            result = mem.read(KEY, 2)
            if result != OK_WORD:
                return "%#x" % result, "-", "-"
            mem.put_bytes(VOTER, b"\x01" + mem.bytes_at(KEY + 2, 32) + b"\x00" + bytes(20))
        else:                                        # 0x285ebb3..0x285ec92
            if voter not in self.members:
                return "0x2c", "-", "-"
            mem.put_bytes(VOTER, b"\x00" + bytes(32) + b"\x01" + address(voter))
        mem.put_bytes(ACTION, struct.pack("<Q", usd) + event_bytes(event) + address(user) + bytes(4))
        m.run(VOTE_FN, {RDI: OUT, RSI: BRIDGE, RDX: ACTION, RCX: VOTER, R8: HISTORY, R9: MEMBERS_REF},
              stack=(TIME_REF,))
        result = mem.read(OUT, 2)
        if result != OK_WORD:
            detail = "-"
            if result == 0x154:
                detail = "usd=%d" % mem.read(OUT + 8, 8)
            elif result == 0x39:
                detail = "want=%d,got=%d" % (mem.read(OUT + 2, 1), mem.read(OUT + 3, 1))
            return "%#x" % result, detail, "-"
        if mem.read(OUT + 0x40, 1) == NONE_TAG:
            return "ok", "-", "-"
        if mem.bytes_at(OUT + 8, 0x39) != event_bytes(event)[:0x39]:
            raise Failure("decided event differs from the voted event")
        decided = "%d:%d" % (mem.read(OUT + 0x48, 8), mem.read(OUT + 0x50, 1))
        credited = m.run(FINISH_FN, {RDI: BRIDGE, RSI: OUT + 8, RDX: OUT + 0x48, RCX: TIME}) & 0xFF
        return "ok", decided, str(credited)

    def ring(self, at, size):
        cap, pointer, head, length = struct.unpack("<QQQQ", self.mem.bytes_at(at, 32))
        if cap == NICHE:
            raise Failure("map %#x became a tree; the scenario is too large for this reader" % at)
        return [self.mem.bytes_at(pointer + size * ((head + i) % cap), size) for i in range(length)]

    def row_rings(self, at, size):
        cap, pointer, head, length = struct.unpack("<QQQQ", self.mem.bytes_at(at, 32))
        if cap == NICHE:
            raise Failure("nested map became a tree")
        return [pointer + size * ((head + i) % cap) for i in range(length)]

    def state(self):
        mem = self.mem
        votes = []
        for row in self.row_rings(BRIDGE + 0x30, 0x88):
            block = mem.read(row, 8)
            log_index = mem.read(row + 0x10, 8)
            decided = "-" if mem.read(row + 0x40, 8) else "%d:%d" % (mem.read(row + 0x48, 8), mem.read(row + 0x50, 1))
            groups = []
            for value in self.row_rings(row + 0x68, 0x60):
                validators = ".".join(str(r[0] - 0x80) for r in self.ring(value + 0x20, 32))
                members = ".".join(str(r[0]) for r in self.ring(value + 0x40, 20))
                groups.append("%d:%d=%s/%s" % (mem.read(value, 8), mem.read(value + 8, 1), validators, members))
            votes.append("%d.%d[%s]%s" % (block, log_index, decided, ",".join(groups)))
        finished = []
        for row in self.ring(BRIDGE + 0x160, 0x68):
            block, _, log_index = struct.unpack_from("<QQQ", row)
            usd, days, seconds, nanos = struct.unpack_from("<QiII", row, 0x40)
            finished.append("%d.%d=%d:%d@%d/%d/%d" % (block, log_index, usd, row[0x54], days, seconds, nanos))
        return (str(mem.read(BRIDGE + 0x1C8, 8)), " ".join(votes) or "-", " ".join(finished) or "-",
                str(len(self.ring(BRIDGE + 0x60, 0x50))))


# A vote is (kind, voter, event, usd, user, time); an event is (block, word, log index, hash byte, tag).
A, B, USER, OTHER = (100, 5, 0, 0x44, 0), (100, 5, 1, 0x44, 0), 0x42, 0x41
T1, T2 = (10, 20, 30), (11, 0, 0)
FULL = 6_000_000


def votes(voters, event=A, usd=FULL, user=USER, time=T1):
    return [(voter[0], int(voter[1:]), event, usd, user, time) for voter in voters.split()]


def scenarios():
    """Yield (name, powers, members, fraction, balance, last pruned block, votes)."""
    three, members = (100, 100, 100), (33, 34, 35)
    yield "tie_dedup_decide_late", three, members, 0.0, 0, 0, votes("V1 V1 V2 V3 V1 M33 V3")
    yield "half_of_members", three, members, 0.5, 0, 0, votes("V1 V2 V3 M33 M33 M34 M35")
    yield "members_first", three, members, 0.5, 0, 0, votes("M33 M34 M35 V1 V2 V3 V1")
    yield "two_thirds_tie", three, members, 2 / 3, 0, 0, votes("V1 V2 V3 M33 M34 M35")
    yield "fraction_one", three, members, 1.0, 0, 0, votes("V1 V2 V3 M33 M34 M35")
    yield "fraction_negative_zero", three, members, -0.0, 0, 0, votes("V1 V2 V3")
    yield "no_members", three, (), 0.5, 0, 0, votes("V1 V2 V3 M33")
    yield "no_members_fraction_zero", three, (), 0.0, 0, 0, votes("V1 V2 V3")
    yield "members_alone", three, members, 0.5, 0, 0, votes("M33 M34 M35")
    yield "no_validators", (), members, 0.0, 0, 0, votes("V1 M33")
    yield "weights", (67, 33, 0), members, 0.0, 0, 0, votes("V3 V2 V1 V3")
    yield "weights_tie", (66, 33, 0), members, 0.0, 0, 0, votes("V1 V3 V2")
    yield "weight_overflow", ((1 << 64) - 1, 1), members, 0.0, 0, 0, votes("V1 V2")
    yield "strangers", three, members, 0.5, 0, 0, votes("V9 M9 V33 M1") + votes("V9 M9", usd=LIMIT)
    for usd in (0, 1, 4_999_999, 5_000_000, 5_000_001, LIMIT - 1, LIMIT, (1 << 64) - 1):
        yield "usd_%d" % usd, (1,), members, 0.0, 3, 0, votes("V1 V1", usd=usd)
    for tag in range(1, 6):
        yield "event_tag_%d" % tag, (1,), members, 0.0, 0, 0, votes("V1 M33", event=A[:4] + (tag,))
    for block, pruned in ((0, 0), (1, 0), (99, 100), (100, 100), (101, 100), ((1 << 64) - 1, 100)):
        yield "block_%d_pruned_%d" % (block, pruned), (1,), members, 0.0, 0, pruned, votes(
            "V1", event=(block,) + A[1:])
    yield "check_order", (1,), members, 0.0, 0, 100, (
        votes("V1", event=A[:4] + (3,), usd=LIMIT) + votes("V1", event=A[:4] + (3,)) + votes("V1"))
    for balance in ((1 << 64) - 1 - FULL, (1 << 64) - FULL, (1 << 64) - 1):
        yield "balance_%d" % balance, (1,), members, 0.0, balance, 0, votes("V1")
    yield "reports_compete", three, members, 0.0, 0, 0, (
        votes("V1 V2") + votes("V1 V2 V3", user=OTHER) + votes("V3") + votes("V1", usd=1)
        + votes("V1 M33", user=OTHER))
    yield "finished_otherwise", (1, 0), members, 0.0, 0, 0, (
        votes("V1") + votes("V1 V2 M33", usd=FULL + 1) + votes("V2 M33", time=T2))
    yield "events_apart", (1,), members, 0.0, 0, 0, (
        votes("V1", event=B) + votes("V1") + votes("V1", event=(100, 4, 9, 1, 0), time=T2)
        + votes("V1", event=(99, 9, 9, 9, 0)) + votes("V1", event=(100, 5, 0, 0x43, 0)))
    # The stake moves between votes. A deposit that has enough votes before a vote is not decided by it.
    yield "stake_drops", three, members, 0.0, 0, 0, (
        votes("V1 V2") + [(100, 100, 10)] + votes("V3 V1 V2") + [three] + votes("V1 V2 V3 M33"))
    yield "stake_drops_members_open", three, members, 0.5, 0, 0, (
        votes("V1 V2 M33 M34") + [(100, 100, 10)] + votes("M35 V3"))
    yield "stake_moves_member_decides", three, members, 0.5, 0, 0, (
        votes("V1 V2 M33") + [(100, 100, 10)] + votes("M34"))
    yield "stake_grows_after_decision", three, members, 0.0, 0, 0, (
        votes("V1 V2 V3") + [(100, 100, 900)] + votes("V3") + [(1, 1, 1)] + votes("V1"))
    state = 0x115
    for index in range(40):
        run = []
        for _ in range(24):
            picks = []
            for _ in range(6):
                state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
                picks.append(state >> 40)
            kind = "VM"[picks[0] % 2]
            voter = picks[1] % 5 + (1 if kind == "V" else 33)
            event = (picks[2] % 3 + 100, 5, picks[2] // 3 % 2, 0x44, int(picks[2] // 6 % 40 == 0))
            usd = (FULL, FULL, 4_999_999)[picks[3] % 3]
            run.append((kind, voter, event, usd, (USER, USER, USER, OTHER)[picks[4] % 4],
                        (picks[5] % 9 - 4, picks[5] // 9 % 5, picks[5] // 45 % 3)))
        yield ("mixed_%02d" % index, ((100, 100, 100), (50, 1, 49, 7), (3, 3))[index % 3],
               (33, 34, 35, 36)[:index % 5], (0.0, 0.25, 0.5)[index // 3 % 3], index, 100 * (index % 7 == 6), run)


COLUMNS = ("scenario", "powers", "members", "fraction", "balance", "pruned", "voter", "event", "report", "time",
           "result", "detail", "credited", "balance_after", "votes_after", "finished_after", "log_after")


def rows(image, relative, patches=None, only=None):
    out = ["\t".join(COLUMNS)]
    for name, powers, members, fraction, balance, pruned, cast in scenarios():
        if only and name not in only:
            continue
        bridge = Bridge(image, relative, powers, members, fraction, patches)
        bridge.mem.write(BRIDGE + 0x1C8, 8, balance)
        bridge.mem.write(BRIDGE + 0x1D0, 8, pruned)
        for item in cast:
            if len(item) == len(powers) == 3:            # new powers of the three validators
                powers = item
                bridge.set_powers(powers)
                continue
            kind, voter, event, usd, user, time = item
            setup = (name, ",".join(map(str, powers)) or "-", ",".join(map(str, members)) or "-",
                     "%016x" % struct.unpack("<Q", struct.pack("<d", fraction))[0], str(balance), str(pruned))
            before = bridge.state()
            result, detail, credited = bridge.vote(kind, voter, event, usd, user, time)
            after = bridge.state()
            if result != "ok" and after != before:
                raise Failure("%s: refused vote changed the state" % name)
            reported = "report" in bridge.log
            if reported != (credited == "1" and int(before[0]) + usd >= 1 << 64):
                raise Failure("%s: overflow report" % name)
            out.append("\t".join(setup + (
                "%s%d" % (kind, voter), ".".join(map(str, event)), "%d:%d" % (usd, user),
                "/".join(map(str, time)), result, detail, credited) + after))
    return out


# (name, address, original bytes, patched bytes, scenarios): each patch must change the table.
CONTROLS = (
    ("limit jae to ja", 0x44D6448, "73", "77", "usd_%d" % LIMIT),
    ("pruned jbe to jb", 0x44D648B, "76", "72", "block_100_pruned_100"),
    ("event tag ignored", 0x44D6453, "742a", "eb2a", "event_tag_3"),
    ("unreported payload allowed", 0x44D65B4, "0f84b3000000", "0f1f44000090", "finished_otherwise"),
    ("minimum jae to ja", 0x44D6935, "73", "77", "usd_5000000"),
    ("member seta to setae", 0x41F7FF8, "97", "93", "two_thirds_tie"),
    ("member rule skipped", 0x41F7C5C, "7506", "9090", "half_of_members"),
    ("validator tie", 0x422E25F, "92", "96", "weights_tie"),
    ("signer miss word", 0x36CA928, "2b", "2c", "strangers"),
)


def check_vote_limit(image, relative):
    """With the limit 0x897 patched to 3, a voter's fifth open report is dropped and others still vote."""
    at = 0x368DC2E
    if image.blob[image.offset(at):image.offset(at) + 4] != struct.pack("<I", 0x897):
        raise Failure("vote limit immediate moved")
    bridge = Bridge(image, relative, (1, 1, 1), (33,), 0.0, {at: 3, at + 1: 0})
    sizes = []
    for voter in ("V1", "M33"):
        for block in range(1, 7):
            bridge.vote(*votes(voter, event=(block, 5, 0, 0x44, 0))[0])
            sizes.append(sum(r.count(v) for r in [bridge.state()[1]] for v in ("=1/", "/33")))
    if sizes != [1, 2, 3, 4, 4, 4, 5, 6, 7, 8, 8, 8]:
        raise Failure("vote limit: %s" % sizes)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    relative = image.relative()
    table = rows(image, relative)
    text = "\n".join(table) + "\n"
    if args.write:
        ORACLE.write_text(text)
    elif ORACLE.read_text() != text:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    check_vote_limit(image, relative)
    for name, at, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(at)
        if image.blob[offset:offset + len(old)] != old:
            raise Failure("%s: bytes at %#x are %s" % (name, at, image.blob[offset:offset + len(old)].hex()))
        patched = rows(image, relative, {at + i: byte for i, byte in enumerate(new)}, {scenario})
        if patched[1:] == [row for row in table[1:] if row.split("\t")[0] == scenario]:
            raise Failure("patch had no effect: " + name)
    print("%d scenarios, %d votes; vote limit checked; %d/%d byte patches change the result" % (
        len({row.split("\t")[0] for row in table[1:]}), len(table) - 1, len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()
