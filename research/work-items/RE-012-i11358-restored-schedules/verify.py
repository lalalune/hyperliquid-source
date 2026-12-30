# SPDX-License-Identifier: MIT
"""Compare #115's schedule handler, expiry scan and full checkpoint writer."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-clocks"))
import clocks115 as c  # noqa: E402

o, x, mp = c.o, c.x, c.mp
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SCAN, CANCEL = 0x54B8F70, 0x54DCFE0
REQUEST, WRAPPER = 0x5569580, 0x55358B0
T0 = o.T0
LIMIT = 0x0CCC_CCCC_CCCC_CCCC
LAST = 8_210_266_876_799_999
# Block offsets in ms and ns, account, absolute deadline in ms. A dash is
# an empty block. None sends a scheduleCancel that clears the deadline.
SERIES = {
    "limits": [
        (4, 0, "A", LIMIT), (100, 1, "A", LIMIT - 1), (101, 0, "A", LIMIT),
        (102, 0, "A", 2**64 - 1), (103, 0, "B", LIMIT - 1), (104, 0, "B", LIMIT),
        (105, 0, "B", 2**64 - 1), (106, 0, "A", 0), (107, 0, "A", LAST),
        (108, 0, "A", LAST + 1), (109, 0, "A", None),
    ],
    "set": [
        (50, 0, "A", T0 + 5050), (100, 999_999, "A", T0 + 5101),
        (120, 0, "B", None), (130, 0, "A", T0 + 6334), (135, 1, "B", T0 + 8200),
        (160, 0, "C", T0 + 7000), (180, 0, "A", None), (200, 0, "A", None),
        (225, 0, "F", None), (230, 0, "D", T0 + 6500), (250, 0, "F", T0 + 6250),
    ],
    "fire": [
        (100, 0, "A", T0 + 5101), (120, 0, "C", T0 + 7120),
        (5100, 999_999, "A", "-"), (5101, 0, "A", "-"),
        (5322, 0, "A", T0 + 11500), (7120, 0, "C", None), (12000, 1, "A", "-"),
    ],
    "count": [
        (100, 0, "A", T0 + 5300), (150, 0, "C", T0 + 5150), (170, 0, "C", T0 + 5171),
        (220, 0, "C", None), (5300, 0, "A", T0 + 11000), (5323, 0, "A", None),
    ],
    "second": [
        (100, 0, "B", T0 + 5150), (120, 0, "B", None), (135, 0, "B", T0 + 5200),
    ],
}


def need(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def seed(label):
    doc = mp.load((c.HERE / "clocks.rmp").read_bytes())
    exchange = doc["exchange"]
    locus = exchange["locus"]
    perp = locus["cls"][0]
    perps = dict(perp["user_states"]["user_to_state"])
    spots = dict(locus["scl"]["user_states"])
    for who, first, spot in [(o.A, 60_000_000, 40_000_000), (o.B, 99_999_999, 0),
                             (o.C, 0, 200_000_000), (o.D, 0, 100_000_000),
                             (o.F, 100_000_000, 0)]:
        for rows, amount in [(perps, first), (spots, spot)]:
            if amount:
                rows[o.hexed(who)].put("S", o.M(s=amount, r=200_000_000 if who == o.B else 3))
    if label == "second":
        other = mp.load(mp.dump(perp))
        dict(other["user_states"]["user_to_state"])[o.hexed(o.B)].put("S", o.M(s=1))
        locus["cls"].append(other)
    if label == "count":
        entries = exchange["user_to_scheduled_cancel"]
        entries.extend([[o.hexed(o.C), o.M(n=10)], [o.hexed(o.A), o.M(n=9)]])
    return mp.dump(doc)


def expired(w):
    # Same frame as RE-008-node115-begin-block-schedule-cancel-expiry.
    # Use the loaded exchange and follow the cancels all the way back.
    saved = list(w.regs)
    w.stops = frozenset((0x54B92A6, 0x54B96BA))
    try:
        w.run(SCAN, {}, stack=[0, 0, w.S] + [0] * 0x90)
    except c.Stop as stop:
        need(stop.args[0] in w.stops, "expiry stop")
    else:
        raise ValueError("missed new-day test")
    finally:
        w.regs[:] = saved
        w.stops = frozenset()


def run(w, delta, nanos, who, deadline):
    ms = T0 + delta
    if w.begin(ms * 1_000_000 + nanos):
        expired(w)
    w.words(w.S, 0)
    status = "-"
    if deadline != "-":
        body = {"type": "scheduleCancel", "time": deadline}
        reply = w.admit(o.NAMES[who], ms, json.dumps(body), sender=o.E)
        need(reply[0] in (14, 15), "reply tag")
        status = o.result(w, reply, "scheduleCancel")
    w.words(w.S, 0)
    return status, w.file()


def replay():
    image = x.load_image(expected=TARGET)
    loaded, rows, seen = {}, [], set()
    for label, inputs in SERIES.items():
        initial = seed(label)
        before = digest(initial)
        if before not in loaded:
            loaded[before] = c.live.Loaded(image, initial)
        w = c.World(image, loaded[before])
        w.step_limit = 200_000_000
        need(w.file() == initial, "initial checkpoint " + label)
        for args in inputs:
            status, checkpoint = run(w, *args)
            rows.append("\t".join(map(str, (label, before, *args, status, digest(checkpoint)))))
        seen.update(w.seen)
    need({0x54848E0, SCAN, CANCEL, WRAPPER, REQUEST, 0x5535DA3, 0x556960E, 0x556972F,
          0x556978B, 0x5569B04, 0x5569B57, 0x5569BF2, 0x5480950} <= seen, "missing path")
    return ("\n".join(rows) + "\n").encode()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    actual = replay()
    need(actual == (HERE / "steps.tsv").read_bytes(), "observations changed")
    print("Linux x86-64 node #115", TARGET)
    print(len(SERIES), "sequences", len(actual.splitlines()), "checkpoints", digest(actual))
