#!/usr/bin/env python3
"""RE-011 #3929: interpreted replay of node #115 `withdraw3` (0x2c3edb0).

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Each scenario builds
one exchange image and runs the target bytes of 0x2c3edb0 with all callees, in particular

    0x43099f0, 0x46aa250  amount text to units        0x4302190  destination text to address
    0x4482830             fee and debit               0x4482950  fee split over the active validators
    0x44d83f0, 0x3689150  bridge request and balance

Stubs: the user-row lookups 0x2b6e390 and 0x2a8cbc0, the withdrawable amount 0x446bdd0, the debit 0x447db40, the credit
0x4472ea0, the rest of the fee 0x4479590 and the user totals 0x2a8a8e0 record their arguments. Allocation, libc memory
functions, the error-record drop and log, the overflow report and a lazy-global touch do nothing to the result.

Without --write the derived table must equal oracle.tsv, which src/action-dispatch/tests/withdraw_emulated.rs replays
on the Rust code.

    python3 research/work-items/RE-011-node115-withdraw3/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location(
    "deposit_votes", HERE.parent / "RE-011-node115-bridge-deposit-votes/verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

from x86_115 import HEAP_BASE, R8, RAX, RCX, RDI, RDX, RSI, Machine, load_image  # noqa: E402

ORACLE = HERE / "oracle.tsv"
WITHDRAW = 0x2C3EDB0
BACKTRACE = 0x6500059            # cached environment switch read at 0x5c8afc7 for a failed amount; 1 is off
EXCHANGE, DEX, EPOCHS = HEAP_BASE + 0x1000, HEAP_BASE + 0x5800, HEAP_BASE + 0x6000
ROWS, STAKES, ACTION = HEAP_BASE + 0x6100, HEAP_BASE + 0x7000, HEAP_BASE + 0x8000
TEXT, USER, OUT, USER_ROW = HEAP_BASE + 0x8100, HEAP_BASE + 0x8500, HEAP_BASE + 0x8600, HEAP_BASE + 0x8700
BRIDGE, STAKING = EXCHANGE + 0xBA0, EXCHANGE + 0x3F08
SENDER = V.address(0x42)
TOTAL = 10 ** 15                 # DEX total at +0x4a8 before the action
USDC = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
TO = "0x" + "11" * 20

DEFAULT = dict(
    destination=TO, amount="7.5", time=12, now=(10, 20, 30), height=1000, open_time=(0, 0, 0), open_height=0,
    base=0, latched=0, ignored=0, balance=10 ** 14, reserve=None, fee=1_000_000, last=0, withdrawable=10 ** 13,
    stakes=(5, 3, 2))


def signed(value):
    return value - (1 << 64) if value >> 63 else value


class Exchange(V.Bridge):
    """One native exchange image. The base class supplies the allocator, libc stand-ins and map reader."""

    def __init__(self, image, relative, s, patches=None):
        self.m = Machine(image, patches)
        self.m.step_limit = 5_000_000
        self.mem = mem = self.m.memory
        mem.reset()
        self.next, self.sizes, self.log = V.ARENA, {}, []

        def returns(value):
            def hook(m):
                m.regs[RAX] = value
            return hook

        def note(name, *args):
            def hook(m):
                self.log.append((name,) + tuple(arg(m) for arg in args))
            return hook

        def who(m):
            return mem.bytes_at(m.regs[RSI], 20)

        def amount(m):
            return signed(m.regs[RDX])

        def entry(m):
            self.log.append(("row", who(m)))
            m.regs[RAX] = USER_ROW

        self.m.calls = {
            0x2B6E390: returns(USER_ROW if s["last"] else 0),
            0x2A8CBC0: entry,
            relative[0x64E5078]: returns(s["withdrawable"]),
            relative[0x64E7170]: note("debit", who, amount),
            0x4472EA0: note("credit", who, amount),
            relative[0x64E7918]: note("rest", lambda m: m.regs[RSI], amount, lambda m: m.regs[RCX] - EXCHANGE),
            0x2A8A8E0: note("accrue", who, amount, lambda m: m.regs[RCX]),
            0x44E0810: lambda m: None,
            0x2C94F00: lambda m: None,
            relative[0x64E0B20]: lambda m: None,
            relative[V.SLOT_ALLOC]: self.alloc,
            relative[V.SLOT_DEALLOC]: lambda m: None,
            V.REALLOC: self.realloc,
            relative[V.SLOT_REPORT]: note("report"),
        }
        self.m.real = V.AllBut(self.m.calls)
        for slot in relative:
            mem.statics[slot] = relative[slot]
        mem.statics.update({V.SLOT_MEMCMP: V.MEMCMP, V.SLOT_MEMCPY: V.MEMCPY, V.SLOT_MEMMOVE: V.MEMMOVE})
        mem.statics[V.LAZY_ONCE] = 0
        mem.statics[BACKTRACE] = 1
        self.m.slots = {V.MEMCMP: self.memcmp, V.MEMCPY: self.memcpy, V.MEMMOVE: self.memcpy, **self.m.calls}

        put, word = mem.put_bytes, mem.write
        put(EXCHANGE, bytes(0x4300))
        put(DEX, bytes(0x510))
        put(USER_ROW, struct.pack("<Q", s["last"]) + bytes([7]) * 0x58)
        put(USER, SENDER)
        word(EXCHANGE + 0x10, 8, s["base"])
        word(EXCHANGE + 0x28, 8, s["height"])
        put(EXCHANGE + 0x60, struct.pack("<iII", *s["now"]))
        put(EXCHANGE + 0x4294, struct.pack("<iII", *s["open_time"]))
        word(EXCHANGE + 0x4228, 8, s["open_height"])
        word(EXCHANGE + 0x37DA, 1, s["latched"])
        word(EXCHANGE + 0xD84, 1, s["ignored"])
        put(EXCHANGE + 0x7C0, struct.pack("<QQQ", 1, DEX, 1))
        word(DEX + 0x4C0, 8, s["fee"])
        word(DEX + 0x4A8, 8, TOTAL)
        if s["reserve"] is not None:
            put(BRIDGE, struct.pack("<QQ", 1, s["reserve"]))
        word(BRIDGE + 0x98 + 8, 8, 8)                # empty flat map
        word(BRIDGE + 0x1C8, 8, s["balance"])
        stakes = s["stakes"]
        put(STAKING, struct.pack("<QQQQ", 1, EPOCHS, 0, 1))
        word(STAKING + 0x58, 8, 7 if stakes is not None else 8)
        stakes = stakes or ()
        put(EPOCHS, struct.pack("<QQQQQ", 7, max(len(stakes), 1), ROWS, 0, len(stakes)) + bytes(0x10))
        for i, stake in enumerate(stakes):
            put(STAKES + 0x20 * i, V.address(0x70) + bytes(4) + struct.pack("<Q", stake))
            put(ROWS + 0x68 * i, V.key(i + 1) + struct.pack("<QQQQ", 1, STAKES + 0x20 * i, 0, 1)
                + V.address(i + 1) + bytes(0x14))
        texts = [s["destination"].encode(), s["amount"].encode()]
        for i, text in enumerate(texts):
            put(TEXT + 0x200 * i, text + b"\0")
            put(ACTION + 0x18 * i, struct.pack("<QQQ", len(text), TEXT + 0x200 * i, len(text)))
        put(ACTION + 0x30, bytes(0x20) + struct.pack("<Q", s["time"]))
        put(OUT, bytes(0x70))

    def withdraw(self):
        """Return (status, changes), with each change checked against the others."""
        mem = self.mem
        before = mem.bytes_at(EXCHANGE, 0x4300), mem.bytes_at(DEX, 0x510), mem.bytes_at(USER_ROW, 0x60)
        self.m.run(WITHDRAW, {RDI: OUT, RSI: USER, RDX: ACTION, RCX: EXCHANGE, R8: 0})
        status = mem.read(OUT, 2)
        self.reported = ("report",) in self.log      # 0x2c3f133 reports a reserve that overflows and saturates
        self.log = [entry for entry in self.log if entry != ("report",)]
        if status != V.OK_WORD:
            after = mem.bytes_at(EXCHANGE, 0x4300), mem.bytes_at(DEX, 0x510), mem.bytes_at(USER_ROW, 0x60)
            if self.log or after != before:
                raise V.Failure("a refused withdrawal changed something")
            return "%#x%s" % (status, ":%d" % mem.read(OUT + 2, 1) if status == 0x79 else ""), "-"
        log = list(self.log)
        name, who, amount = log.pop(0)
        credits = []
        while log[0][0] == "credit":
            credits.append("%d=%d" % (log[0][1][0], log.pop(0)[2]))
        rest = 0
        if log[0][0] == "rest":
            _, first, rest, routes = log.pop(0)
            if (first, routes) != (0, 0x7D8):
                raise V.Failure("arguments of 0x4479590")
        (row,) = self.ring(BRIDGE + 0x98, 0x68)
        nonce, = struct.unpack_from("<Q", row)
        selected, _, none, _, _, cap, inner, head, length = struct.unpack_from("<9Q", row, 0x20)
        net, = struct.unpack("<Q", mem.bytes_at(inner, 8))
        expected = [("row", SENDER), ("accrue", SENDER, -amount, 0)]
        balance = int.from_bytes(before[0][0xD68:0xD70], "little")
        checks = (
            (name, who) == ("debit", SENDER), log == expected, row[8:28] == SENDER, (cap, head, length) == (1, 0, 1),
            (selected, none) == (1, 0), mem.read(BRIDGE + 0x1C8, 8) == balance - net,
            mem.read(DEX + 0x4A8, 8) == TOTAL - net, mem.read(USER_ROW, 8) == nonce,
            mem.bytes_at(USER_ROW + 8, 0x58) == bytes([7]) * 0x36 + b"\0" + bytes([7]) * 0x21)
        if not all(checks):
            raise V.Failure("inconsistent changes: %s" % (checks,))
        return "ok", "%d %d %s %d %s %d" % (
            amount, net, mem.bytes_at(inner + 8, 20).hex(), nonce, ",".join(credits) or "-", rest)


def scenarios():
    """Yield (name, fields that differ from DEFAULT)."""
    yield "plain", {}
    for amount in ("0", "0.0000004", "0.0000005", "0.0000015", "1", "1.000001", "1.0000005", "1.0000015", "-5", "+5",
                   "", " 5", "5 ", "5.", ".5", "1e3", "1e-9", "x", "nan", "inf", "10000000", "10000000.000001",
                   "10000000.0000005", "79228162514264337593543950336", "18446744073709.551615", "3.1" + "0" * 97,
                   "3.1" + "0" * 98):
        yield "amount " + amount[:34] + ("#%d" % len(amount) if len(amount) > 34 else ""), dict(amount=amount)
    for name, destination in (
            ("bare", "11" * 20), ("padded", "0x000" + "11" * 20), ("short", "0x" + "11" * 19 + "1"),
            ("long", "0x1" + "11" * 20), ("letter", "0x" + "11" * 19 + "1g"), ("empty", ""), ("upper", "0X" + "11" * 20),
            ("zero", "0x" + "00" * 20), ("one", "0x" + "00" * 19 + "01"), ("usdc", USDC), ("usdc_lower", USDC.lower()),
            ("usdc_next", USDC.lower()[:-1] + "2"), ("usdc_tail", "0x" + "00" * 16 + "268e5831"),
            ("self", "0x" + "42" * 20), ("text_100", "0x" + "0" * 58 + "11" * 20), ("text_101", "0x" + "0" * 59 + "11" * 20)):
        yield "to_" + name, dict(destination=destination)
    for time, last in ((0, 0), (1, 0), (12, 11_999), (12, 12_000), (12, 12_001), ((1 << 64) // 1000, 0),
                       ((1 << 64) // 1000, (1 << 64) - 1), ((1 << 64) // 1000 + 1, 0), ((1 << 64) - 1, 0)):
        yield "time_%d_last_%d" % (time, last), dict(time=time, last=last)
    for now in ((10, 20, 30), (10, 20, 29), (10, 19, 99), (9, 99, 99), (11, 0, 0), (-1, 99, 99)):
        yield "open_at_%d_%d_%d" % now, dict(now=now, open_time=(10, 20, 30))
    yield "open_before_year_0", dict(now=(-5, 0, 0), open_time=(-6, 9, 9))
    for height, base in ((999, 0), (1000, 0), (4999, 0), (5000, 0), (5001, 2), ((1 << 64) - 1, (1 << 64) - 9),
                         ((1 << 64) - 2, (1 << 64) - 9)):
        yield "height_%d_base_%d" % (height, base), dict(height=height, base=base, open_time=(11, 0, 0))
    yield "open_height_below", dict(height=1000, open_height=1001)
    yield "open_height_at", dict(height=1000, open_height=1000)
    yield "latched", dict(latched=1)
    yield "latch_ignored", dict(latched=1, ignored=1)
    for balance, reserve in ((7_500_000, None), (7_499_999, None), (7_500_000, 0), (7_500_001, 2), (7_500_002, 2),
                             ((1 << 64) - 1, (1 << 64) - 1), ((1 << 64) - 2, (1 << 64) - 1), (0, None)):
        yield "bridge_%d_keeps_%s" % (balance, reserve), dict(balance=balance, reserve=reserve)
    yield "bridge_and_limit", dict(amount="10000000.000001", balance=10 ** 13)
    for fee in (0, 1, 7_499_998, 7_499_999, 7_500_000, 7_500_001, (1 << 64) - 1):
        yield "fee_%d" % fee, dict(fee=fee)
    for withdrawable in (0, 7_499_999, 7_500_000, (1 << 64) - 1):
        yield "withdrawable_%d" % withdrawable, dict(withdrawable=withdrawable)
    top = (1 << 64) - 1
    for name, stakes in (
            ("no_epoch", None), ("none", ()), ("zero", (0, 0)), ("one", (9,)), ("with_zero", (0, 4, 0, 5)),
            ("thirds", (1, 1, 1)), ("sevenths", (1, 2, 4)), ("tiny", (1, 10 ** 12)), ("top", (top,)),
            ("over", (top, top)), ("over_3", (top, 5, top)), ("odd", (9007199254740993, 1)),
            ("round", (9223372036854775809, 9223372036854775807)), ("many", tuple(range(1, 21)))):
        for fee in (1_000_000, 999_999, 1, 7):
            yield "stakes_%s_fee_%d" % (name, fee), dict(stakes=stakes, fee=fee)
    yield "divides_first", dict(stakes=(1, 48), fee=49)           # 1 / 49 * 49 is below 1 in binary64
    yield "large_fee_over", dict(stakes=(top, top), fee=9_999_999_999_999, amount="10000000")
    yield "large_fee_thirds", dict(stakes=(1, 1, 1), fee=9_999_999_999_999, amount="10000000")
    # Two faults at once show which check comes first.
    faults = (dict(amount="1" * 101), dict(open_time=(11, 0, 0)), dict(latched=1), dict(time=top), dict(last=top),
              dict(amount="x"), dict(amount="0"), dict(amount="20000000", balance=1), dict(amount="20000000"),
              dict(destination="x"), dict(destination=USDC), dict(fee=8_000_000, amount="7"), dict(withdrawable=1))
    for i, first in enumerate(faults):
        for j, second in enumerate(faults[i + 1:], i + 1):
            yield "order_%d_%d" % (i, j), {**second, **first}


COLUMNS = ("scenario",) + tuple(DEFAULT) + ("result", "changes")


def text(value):
    if value is None:
        return "none"
    if isinstance(value, tuple):
        return ",".join(map(str, value)) or "-"
    return str(value)


def rows(image, relative, patches=None, only=None):
    out = ["\t".join(COLUMNS)]
    for name, fields in scenarios():
        if only is None or name == only:
            s = {**DEFAULT, **fields}
            exchange = Exchange(image, relative, s, patches)
            result = exchange.withdraw()
            if exchange.reported != name.endswith("_keeps_%d" % ((1 << 64) - 1)):
                raise V.Failure("overflow report")
            out.append("\t".join((name,) + tuple(text(value) for value in s.values()) + result))
    return out


# (name, address, original bytes, patched bytes, scenario): each patch must change the row.
CONTROLS = (
    ("text limit", 0x2C3EDDB, "4983ff65", "4983ff64", "to_text_100"),
    ("time setl to setge", 0x2C3EE02, "410f9cc1", "410f9dc1", "open_at_9_99_99"),
    ("latch", 0x2C3EE9B, "7510", "eb10", "latched"),
    ("nonce jbe to jb", 0x2C3EF09, "0f869f000000", "0f829f000000", "time_12_last_12000"),
    ("bridge jbe to jb", 0x2C3F11D, "7641", "7241", "bridge_7500000_keeps_None"),
    ("limit jbe to jb", 0x2C3F17F, "760f", "720f", "amount 10000000"),
    ("zero address allowed", 0x2C3F206, "0f8411010000", "909090909090", "to_zero"),
    ("USDC allowed", 0x2C3F23B, "0f84dc000000", "909090909090", "to_usdc"),
    ("fee jbe to jb", 0x448285E, "767c", "727c", "fee_7500000"),
    ("withdrawable jb to jbe", 0x4482896, "7244", "7644", "withdrawable_7500000"),
    ("zero stake skipped", 0x4482D9E, "0f840cffffff", "909090909090", "stakes_with_zero_fee_7"),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    relative = image.relative()
    table = rows(image, relative)
    names = [row.split("\t")[0] for row in table[1:]]
    if len(set(names)) != len(names):
        raise V.Failure("scenario names repeat")
    body = "\n".join(table) + "\n"
    if args.write:
        ORACLE.write_text(body)
    elif ORACLE.read_text() != body:
        raise SystemExit("oracle.tsv differs from the interpreted target bytes")
    for name, at, old, new, scenario in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        offset = image.offset(at)
        if image.blob[offset:offset + len(old)] != old or len(old) != len(new):
            raise V.Failure("%s: bytes at %#x are %s" % (name, at, image.blob[offset:offset + len(old)].hex()))
        patches = {at + i: byte for i, byte in enumerate(new)}
        try:
            patched = rows(image, relative, patches, scenario)[1:]
        except V.Failure as failure:
            patched = [str(failure)]
        if patched == [table[1 + names.index(scenario)]]:
            raise V.Failure("patch had no effect: " + name)
    accepted = sum(row.split("\t")[-2] == "ok" for row in table[1:])
    print("%d scenarios, %d accepted; %d/%d byte patches change the result" % (
        len(names), accepted, len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()
