# SPDX-License-Identifier: MIT
"""Observe deposit decisions and both statistics twins on the same guest state."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-011-node115-bridge-deposit-votes"))
import verify as v

image = v.load_image()
digest = hashlib.sha256(image.blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
twins = (0x5AFEDF0, 0x5AFF7C0)
for start, end in [(0x44D6400, 0x44D667C), (0x44D6680, 0x44D69E7),
                   (0x57F2610, 0x57F2826), (0x53758A0, 0x5375F9C),
                   (twins[0], 0x5aff7bd), (twins[1], 0x5b0018d)]:
    assert image.exact_fde(start) == (start, end)
for delta in (0, twins[1] - twins[0]):
    for site, dest in [(0x5afee51, 0x57f2610), (0x5afef08, 0x57f2610), (0x5afef73, 0x53758a0)]:
        opcode, rel = struct.unpack_from("<Bi", image.blob, image.offset(site + delta))
        assert opcode == 232 and site + delta + 5 + rel == dest

day = (2024 << 13) + 16 + 7
a = (day, 10, 750000000)
b = (day, 11, 0)
limit = (day, 11, 250000000)
midnight = (day, 86399, 750000000)
last = (0x7fffd6de, 86399, 999999999)


def vote(index, sender=1, usd=5000000, t=a):
    return ("V" if sender == 1 else "M", t, sender, 100, 700 + index, index, 40 + index, usd)


def tick(t, seconds=0.5):
    return ("tick", t, seconds)


cases = {
    "conflict": [tick(a), vote(1, 34), vote(1, 33, 4999999), vote(1, 1, 4999999),
                 vote(1, 1, 4999999), vote(2, t=b), vote(2, 34, t=b),
                 tick((day, 11, 249999999)), tick(limit), vote(1, 33, 4999999, limit),
                 tick((day, 11, 500000000)), tick((day, 12, 0))],
    "fifo": [vote(3, t=b), vote(1), vote(2), tick(limit), tick((day, 11, 500000000))],
    "carry": [vote(1, t=midnight), tick((day+16, 0, 249999999)), tick((day+16, 0, 250000000))],
    "overflow": [vote(1, t=last), tick((last[0], last[1], last[2]-1)), tick(last)],
    "negative": [vote(1), tick(a, -1.0)],
}


def stamp(raw):
    d, s, n = struct.unpack_from("<iII", raw)
    return f"{d}/{s}/{n}" if d else "-"


def observe(guest, result):
    ring = lambda offset, width: guest.ring(v.BRIDGE + offset, width)
    queue = []
    for row in ring(0x60, 80):
        block, word, log = struct.unpack_from("<QQQ", row, 16)
        assert row[40:72] == bytes([row[40]]) * 32
        queue.append(f"{block}:{word}:{log}:{row[40]}:{row[72]}@{stamp(row)}")
    stats = []
    for row in ring(0x180, 56):
        nv, ne = struct.unpack_from("<QQ", row, 24)
        stats.append(f"{row[0]}:{nv}/{ne}@{stamp(row[40:])}")
    active = sorted(struct.unpack_from("<Q", row, 16)[0] for row in ring(0x30, 136))
    balance = guest.mem.read(v.BRIDGE + 0x1c8, 8)
    lfd = stamp(guest.mem.bytes_at(v.BRIDGE + 0x1d8, 12))
    return (f"{result} bal={balance} finished={len(ring(0x160, 104))} active=[{','.join(map(str, active))}] "
            f"queue=[{','.join(queue)}] last={lfd} stats=[{','.join(stats)}]")


def target(steps, twin, patches=None):
    guest = v.Bridge(image, image.relative(), (1,), (33, 34), 0.0, patches)
    put = guest.mem.put_bytes
    ctx = v.HEAP_BASE + 0x9000
    put(ctx, bytes(0x1600))
    guest.mem.write(v.BRIDGE + 0x188, 8, 8)
    # Start at the final slot to exercise physical wrap on the next append and pop.
    put(v.BRIDGE + 0x60, struct.pack("<4Q", 3, v.HEAP_BASE + 0xb000, 2, 0))
    rows = []
    for op, now, *args in steps:
        if op == "tick":
            put(v.TIME, struct.pack("<iII", *now))
            put(v.BRIDGE + 0x1c0, struct.pack("<d", *args))
            guest.m.run(twin, {v.RDI: v.BRIDGE, v.RSI: v.TIME, v.RDX: v.MEMBERS_REF, v.RCX: ctx})
            result = "tick"
        else:
            who, block, word, log, byte, usd = args
            status, _, credit = guest.vote(op, who, (block, word, log, byte, 0), usd, 66, now)
            result = status if status != "ok" else ("record" if credit == "-" else "finish"+credit)
        rows.append(observe(guest, result))
    if not patches:
        assert {0x44d6680, 0x57f2610, 0x53758a0, 0x15ed960, 0x162a9a0} <= guest.m.seen
    return rows


for name, steps in cases.items():
    lines = [" ".join(map(str, (op, *now, *args))) for op, now, *args in steps]
    rust = subprocess.check_output([sys.argv[1]], input="\n".join(lines)+"\n", text=True).splitlines()
    for twin in twins:
        actual = target(steps, twin)
        for i, (expected, got) in enumerate(zip(actual, rust, strict=True)):
            assert expected == got, (name, hex(twin), i, expected, got)
    print(name, "both twins == Rust")
    for line, row in zip(lines, rust):
        print(line, "=>", row)

for site, old, new, label in [(0x57f27a8, 0x77, 0x73, "strict maturity"),
                              (0x44d6935, 0x73, 0x77, "strict credit"),
                              (0x44d68c2, 1, 0, "lost append")]:
    assert image.blob[image.offset(site)] == old
    steps = cases["conflict"]
    clean = target(steps, twins[0])
    corrupt = target(steps, twins[0], {site: new})
    at = next(i for i, pair in enumerate(zip(clean, corrupt)) if pair[0] != pair[1])
    print("caught", label, hex(site), "step", at, "=>", corrupt[at])
