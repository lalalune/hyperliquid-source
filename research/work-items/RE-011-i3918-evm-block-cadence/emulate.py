#!/usr/bin/env python3
"""RE-011 #3918: at which L1 blocks node #115 builds an EVM block, from its bytes.

Runs the end of an L1 block, 0x2c71eb0, from its entry to 0x2c72945, where it leaves the EVM. Python serves the builder
0x2c71250 (it records the lane and the guards, and returns no item) and the clock. The report of the elapsed time
behind each build is jumped over, by a change of the target's bytes in memory.

  python3 emulate.py --write | --verify | --self-test
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "l1_to_evm_queues_emulate", HERE.parent / "RE-011-i3918-l1-to-evm-queues" / "emulate.py")
Q = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(Q)
F, X, B, R2 = Q.F, Q.X, Q.B, Q.R2
EXCH = B.EXCH

END_BLOCK, EVM_DONE = 0x2C71EB0, 0x2C72945
BUILD = 0x2C71250
NOW, ELAPSED, DROP_ITEMS = 0x5C842E0, 0x5C84210, 0x2825DA0
SMALL_REPORT, SMALL_DONE = 0x2C72115, 0x2C72444    # behind the restore of rbp, which only the report changes
BIG_REPORT, BIG_DONE = 0x2C7264C, 0x2C72925
PANIC = 0x64DF6B8                           # slot of core::panicking::panic
TIME, ENABLED, INITIALIZED = 0x60, 0x42AD, 0x37D8
SMALL, BIG = 0x3370, 0x3720                 # bucket_guard of the two contexts: bucket_millis, last_bucket
STOP = 0x100                                # no code of the target: ends the run


class Done(Exception):
    pass


def packed(ms):
    """chrono's NaiveDateTime: year << 13 | ordinal << 4 | flags, seconds of the day, nanoseconds."""
    at = datetime.datetime(1970, 1, 1) + datetime.timedelta(milliseconds=ms)
    date = at.year << 13 | at.timetuple().tm_yday << 4 | 0xF
    return struct.pack("<iII", date, at.hour * 3600 + at.minute * 60 + at.second, at.microsecond * 1000)


def jump(at, to, op=0xE9):
    return {at + i: b for i, b in enumerate(bytes([op]) + struct.pack("<i", to - at - 5))}


def make_machine(image, patches=None):
    changes = {
        # xor ecx,ecx sets the flag that the unlock at the end of the report leaves
        SMALL_REPORT: 0x31, SMALL_REPORT + 1: 0xC9, **jump(SMALL_REPORT + 2, SMALL_DONE),
        **jump(BIG_REPORT, BIG_DONE), **jump(EVM_DONE, STOP, 0xE8)}
    body = F.make_body(image, {**changes, **(patches or {})})
    m = body.m
    body.built = []

    def build(mm):
        guards = [mm.memory.read(EXCH + at + 8, 8) for at in (SMALL, BIG)]
        body.built.append((mm.regs[X.RDX] & 0xFF, *guards))
        mm.memory.put_bytes(mm.regs[X.RDI], struct.pack("<QQQ", 0, 8, 0))

    def done(_mm):
        raise Done

    def now(mm):
        mm.regs[X.RAX], mm.regs[X.RDX] = 1, 0

    def panic(_mm):
        raise R2.Panic("panic")

    m.calls[image.relative()[PANIC]] = panic
    m.calls.update({BUILD: build, STOP: done, NOW: now, ELAPSED: lambda _: None, DROP_ITEMS: lambda _: None})
    return body


def run(body, ms, small, big, enabled=1, initialized=1):
    R2.reset(body.mach)
    B.put_state(body, Q.BASE)
    m = body.m
    m.memory.put_bytes(EXCH + TIME, packed(ms))
    m.memory.put_bytes(EXCH + SMALL, struct.pack("<QQ", *small))
    m.memory.put_bytes(EXCH + BIG, struct.pack("<QQ", *big))
    m.memory.write(EXCH + ENABLED, 1, enabled)
    m.memory.write(EXCH + INITIALIZED, 1, initialized)
    body.built.clear()
    try:
        m.run(END_BLOCK, {X.RDI: R2.OUT, X.RSI: EXCH})
        raise X.Halt("the end of the block returned")
    except Done:
        result = "ok"
    except R2.Panic as exc:
        return "panic", "-", "-", "-"
    after = [m.memory.read(EXCH + at + 8, 8) for at in (SMALL, BIG)]
    return result, ",".join("%d/%d/%d" % b for b in body.built) or "-", *map(str, after)


def cases():
    t = 1_766_655_000_000
    for ms in (t, t + 1, t + 999, t + 1000, t - 1, t + 59_999, t + 60_000, 1_708_473_599_999, 0, 86_399_999, 4_102_444_800_123):
        for small, big in ((1000, 60_000), (2000, 60_000), (1, 7)):
            for back in ((0, 0), (1, 0), (0, 1), (1, 1), (5, 5), (-1, -1)):
                rows = [(p, max(ms // p - b, 0)) for p, b in zip((small, big), back)]
                yield (ms, *rows, 1, 1)
    yield t, (1000, 0), (60_000, 0), 0, 1
    yield t, (1000, 0), (60_000, 0), 0, 0
    yield t, (1000, 0), (60_000, 0), 1, 0
    yield -1, (1000, 0), (60_000, 0), 1, 1
    yield -86_400_000 * 400, (1000, 0), (60_000, 0), 1, 1
    yield t, (2 ** 40, 0), (2 ** 63, 0), 1, 1
    rng = random.Random(60_000)
    for _ in range(400):
        ms = rng.choice((rng.randrange(4 * 10 ** 12), t + rng.randrange(120_000)))
        rows = [(p, max(ms // p + rng.randrange(-2, 2), 0)) for p in (rng.choice((1000, 2000, rng.randrange(1, 10 ** 6))),
                                                                    rng.choice((60_000, rng.randrange(1, 10 ** 13))))]
        yield (ms, *rows, 1, 1)


HEAD = "time_ms\tsmall_millis\tsmall_bucket\tbig_millis\tbig_bucket\tevm_enabled\tis_initialized\tresult\tbuilt\tsmall_after\tbig_after"


def generate(image, patches=None):
    body = make_machine(image, patches)
    out = [HEAD]
    for ms, small, big, enabled, initialized in cases():
        out.append("\t".join(map(str, (ms, *small, *big, enabled, initialized,
                                       *run(body, ms, small, big, enabled, initialized)))))
    return "\n".join(out) + "\n"


CONTROLS = [
    ("small_seta_to_setb", 0x2C72013 + 1, 0x97, 0x92, False),    # only the metric label's flag: no row may change
    ("small_jbe_to_jb", 0x2C7202C + 1, 0x86, 0x82, True),
    ("big_jbe_to_jb", 0x2C7253A + 1, 0x86, 0x82, True),
    ("enabled_0_to_1", 0x2C71EC1 + 6, 0x00, 0x01, True),
    ("initialized_0_to_1", 0x2C71EDA + 6, 0x00, 0x01, True),
    ("small_last_bucket_offset", 0x2C71FDE + 3, 0x78, 0x70, True),
]


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("--write", "--verify", "--self-test"):
        mode.add_argument(name, action="store_true")
    args = parser.parse_args()
    image, blob = B.load()
    text = generate(image)
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        sys.exit("cases.tsv differs from the run")
    rows = [line.split("\t") for line in text.splitlines()[1:]]
    lanes = [r[8].split(",") if r[8] != "-" else [] for r in rows]
    print("rows=%d none=%d small=%d big=%d both=%d panics=%d" % (
        len(rows), sum(r[7] == "ok" and r[8] == "-" for r in rows), sum([b[0] for b in x] == ["0"] for x in lanes),
        sum([b[0] for b in x] == ["1"] for x in lanes), sum([b[0] for b in x] == ["0", "1"] for x in lanes),
        sum(r[7] == "panic" for r in rows)))
    if not args.self_test:
        return
    for name, va, old, new, expect in CONTROLS:
        if blob[image.offset(va)] != old:
            sys.exit("control %s: the byte at %#x is %#x" % (name, va, blob[image.offset(va)]))
        try:
            changed = generate(image, {va: new}) != text
        except (X.Halt, X.EvidenceError):
            changed = True
        print("control %-26s %s" % (name, "changes rows" if changed else "changes no row"))
        if changed != expect:
            sys.exit("control %s: unexpected" % name)


if __name__ == "__main__":
    main()
