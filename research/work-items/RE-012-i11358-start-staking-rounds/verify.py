# SPDX-License-Identifier: MIT
"""The #115 block entry stores the supplied round in three places."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-clocks"))
import clocks115 as clocks  # noqa: E402

mp, x = clocks.mp, clocks.x
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x5483850
STORES = (0x54838F1, 0x54838F5, 0x54838FC)
OFFSETS = (0x30, 0xE08, 0xF28)
BLOCKS = [(1, 17), (2, 106), (319, 0xFFFF_FFFF), (322, 0x100000000),
          (340, 0x1122334455667788), (7333, 0xFFFFFFFFFFFFFFFF)]


def need(ok, what):
    if not ok:
        raise ValueError(what)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seed():
    doc = mp.load((clocks.HERE / "clocks.rmp").read_bytes())
    stake = doc["exchange"]["c_staking"]
    # Distinguish both trackers from the input context round and each other.
    for k, value in (("stakes", 31), ("jailed_signers", 53)):
        stake[k].put("current_round", value)
    return mp.dump(doc)


def records(raw):
    e = mp.load(raw)["exchange"]
    st = e["c_staking"]
    ctx = e["locus"]["ctx"]
    return ctx["height"], (ctx["round"], st["stakes"]["current_round"], st["jailed_signers"]["current_round"])


class Rounds(clocks.World):
    omit = None

    def enter(self, ns, stops, skipped=frozenset()):
        seconds, nanos = divmod(ns, 10**9)
        days, seconds = divmod(seconds, 86_400)
        stamp = self.new(12, struct.pack("<iII", clocks.live.packed_day(days), seconds, nanos))
        state = self.new(8, struct.pack("<Q", self.S))
        return self.until(stops, ENTRY, (self.zero(0x40), state, stamp, self.requested, 0), skipped)

    def step(self, row):
        # A control drops exactly one register-to-memory store in the
        # interpreter. Neither the input image nor its instructions change.
        if row.va == self.omit:
            return row.next
        return super().step(row)

    def block(self, delta, requested):
        self.requested = requested
        bucket = self.begin((clocks.o.T0 + delta) * 1_000_000)
        raw = self.file()
        height, values = records(raw)
        need(height == self.q(self.S + 0x28), "height")
        need(values == tuple(self.q(self.S + k) for k in OFFSETS), "round word layout")
        return bucket, height, values, raw


def replay():
    image = x.load_image(expected=TARGET)
    raw = seed()
    initial = clocks.live.Loaded(image, raw)

    def fresh():
        w = Rounds(image, initial)
        w.step_limit = 200_000_000
        need(w.file() == raw, "initial writer")
        return w

    w = fresh()
    first_height, before = records(raw)
    need(before == (15, 31, 53), "initial rounds")
    rows = []
    buckets = set()
    for index, (delta, requested) in enumerate(BLOCKS, 1):
        bucket, height, values, after = w.block(delta, requested)
        buckets.add(bucket)
        need(height == first_height + index and values == (requested,) * 3, "block output")
        rows.append("\t".join(map(str, (sha(raw), delta, requested, int(bucket), height, sha(after)))))
    need(buckets == {True, False}, "bucket coverage")
    need({ENTRY, *STORES, 0x5480950} <= w.seen, "path")
    for lane, address in enumerate(STORES):
        w = fresh()
        w.omit = address
        _, height, values, after = w.block(*BLOCKS[0])
        expected = [BLOCKS[0][1]] * 3
        expected[lane] = before[lane]
        need(height == first_height + 1 and values == tuple(expected), "omit one store")
        need(sha(after) != rows[0].split("\t")[-1], "control writer")
    return ("\n".join(rows) + "\n").encode()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    actual = replay()
    need(actual == (HERE / "rounds.tsv").read_bytes(), "changed observations")
    print("Linux x86-64 node #115", TARGET)
    print(len(BLOCKS), "blocks", len(STORES), "omitted-store controls", sha(actual))
