# SPDX-License-Identifier: MIT
"""Read the reserveRequestWeight reply, payments and both request counters in #115."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-clocks"))
import clocks115 as c  # noqa: E402

x, o, mp = c.x, c.o, c.mp
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIMIT = 0x0CCC_CCCC_CCCC_CCCC
MAX = (1 << 64) - 1
X = bytes([99]) * 20
USERS = dict(A=o.A, B=o.B, C=o.C, F=o.F, X=X)
PAYEES = [bytes([n]) * 20 for n in (1, 8, 5)]
# The fourth word is the nonce offset. Repeated nonces do not reach payment.
CASES = {
    "spend": [
        ("F", 0, "-", 0), ("F", 5, "A", 1), ("F", 9, "B", 2),
        ("F", 123, "-", 3), ("F", 12, "C", 4), ("F", 1, "X", 5),
        ("F", LIMIT - 1, "X", 6), ("F", LIMIT, "X", 7),
        ("F", LIMIT - 1, "-", 8), ("F", 2_000_000_000, "-", 9),
        ("F", 1_999_999_850, "-", 10), ("F", 1, "-", 11),
        ("F", 1, "C", 12), ("F", 0, "B", 13),
    ],
    "bounds": [
        ("F", 1, "X", 0), ("F", MAX, "A", 0), ("F", MAX, "A", 1),
        ("F", LIMIT - 1, "X", 2), ("F", MAX // 500 + 1, "F", 3),
        ("F", MAX // 500, "F", 4), ("F", LIMIT // 500 + 1, "F", 5),
        ("F", LIMIT // 500, "F", 6), ("F", 0, "-", 7),
    ],
    "margin": [
        ("B", 2_000_000_000, "F", 0), ("B", 1_999_942_141, "C", 1),
        ("B", 1_999_942_140, "C", 2), ("B", 1, "C", 3),
        ("B", 0, "C", 4), ("C", 600, "B", 5),
    ],
}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def seed():
    doc = mp.load((c.HERE / "clocks.rmp").read_bytes())
    locus = doc["exchange"]["locus"]
    fees = locus["ftr"]
    fees.put("total_fees_collected", 0)
    fractions = fees["fee_schedule"]["extra_destination_fractions"]
    fractions[0][1], fractions[1][1] = 0.25, 0.125
    dict(locus["scl"]["user_states"])[o.hexed(o.C)].put("S", o.M(s=25_000_050, r=1))
    locus["ust"].append([o.hexed(o.F), o.M()])
    dict(locus["ust"])[o.hexed(o.A)].put("r", MAX - 3)
    return mp.dump(doc)


def budget(w, user):
    # The reader takes the other Locus layout. For this interpreter-only
    # input, spot stays at +0x3f0. The DEX vector and ust move by 0xb70.
    large = w.zero(0x5600)
    w.memory.copy(large, w.S, 0x7C0)
    w.memory.copy(large + 0x1330, w.S + 0x7C0, 0x3900)
    # Four budget words followed by a 12-byte timestamp.
    out = w.zero(48)
    key = w.new(20, user)
    w.memory.write(out + 44, 4, 0x13579BDF)
    w.call(0x2B91990, (out, large, key))
    need(w.u(out + 44, 4) == 0x13579BDF and w.b(key, 20) == user, "output extent")
    return struct.unpack("<4Q", w.b(out, 32))


def observe(w, payer, target):
    locus = mp.load(w.file())["exchange"]["locus"]
    perps = dict(locus["cls"][0]["user_states"]["user_to_state"])
    ust = dict(locus["ust"])
    cells = []
    for user in (payer, target, *PAYEES):
        row = perps.get(o.hexed(user))
        cells.append("-" if row is None else dict(row).get("u", 0))
    cells.append(locus["ftr"]["total_fees_collected"])
    for user in (payer, target):
        row = ust.get(o.hexed(user))
        if row is None:
            cells.extend(["-", "-"])
        else:
            cells.extend([dict(row).get("R", 0), dict(row).get("r", 0)])
        cells.extend(budget(w, user))
    return cells


def replay():
    image = x.load_image(expected=TARGET)
    need(image.relative()[0x64E5078] == 0x446BDD0, "withdrawable")
    need(image.relative()[0x64E7170] == 0x447DB40, "debit")
    need(image.relative()[0x64E7918] == 0x4479590, "fee")
    raw = seed()
    initial = c.live.Loaded(image, raw)
    rows, seen = [], set()
    for label, actions in CASES.items():
        w = c.World(image, initial)
        w.step_limit = 200_000_000
        need(w.file() == raw, "initial round trip")
        for i, (key, weight, to, offset) in enumerate(actions):
            payer = USERS[key]
            target = payer if to == "-" else USERS[to]
            w.begin((o.T0 + 160 + i) * 1_000_000)
            w.words(w.S, 0)
            body = {"type": "reserveRequestWeight", "weight": weight}
            if to != "-":
                body["destination"] = o.hexed(target)
            result = w.admit(payer, o.T0 + 160 + offset, json.dumps(body), sender=o.E)
            need(result[0] in (14, 15), "result tag")
            reply = o.result(w, result, "reserveRequestWeight")
            w.words(w.S, 0)
            row = (label, i, key, weight, to, offset, reply, *observe(w, payer, target))
            rows.append("\t".join(map(str, row)))
        seen.update(w.seen)
    need({0x54848E0, 0x550F600, 0x550FBDF, 0x550FC03, 0x550FD2E,
          0x55F5CC0, 0x55F5DC6, 0x55F5DBF, 0x55F5E35,
          0x55F5DCD, 0x55F5E17, 0x446BDD0, 0x447DB40, 0x4479590, 0x2B91990,
          0x5480950} <= seen, "path")
    need(0x58C2300 not in seen, "other router")
    return ("\n".join(rows) + "\n").encode()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    actual = replay()
    need(actual == (HERE / "actions.tsv").read_bytes(), "changed observations")
    print("Linux x86-64 node #115", TARGET)
    print("input", hashlib.sha256(seed()).hexdigest())
    print(len(CASES), "sequences", len(actual.splitlines()), "requests", hashlib.sha256(actual).hexdigest())
