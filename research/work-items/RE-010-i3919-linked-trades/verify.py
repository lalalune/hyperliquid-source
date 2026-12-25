#!/usr/bin/env python3
"""Trades of node #115 with orders that have a parent, a peer or children.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors

Whole calls of 0x58fc770, 0x555d440 and 0x58e0280 on one perpetual book. tools/x86_115.py interprets the instructions.
Nothing of the target is executed.
"""
import argparse
import hashlib
import sys
from concurrent.futures import ProcessPoolExecutor
from itertools import zip_longest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-i3919-scheduled-cancel-spot-linked"))
import expire_world as ew  # noqa: E402

rt, r, x, require = ew.rt, ew.r, ew.x, ew.require
VECTORS = HERE.parents[2] / "src/exchange/tests/data/linked_trades_115.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASH = 100_000_000


def place(user, side, price, lots, reduce=0, tif=2):
    return f"place {user} {side} {price} {lots} {tif} {reduce} - 0"


def stored(user, side, price, lots, trigger, kind, reduce=0):
    """A trigger order: the change of an order that does not exist."""
    return f"modify {user} 999 {side} {price} {lots} t{trigger}/0/{kind} {reduce} - 1"


# 100, 101 and 104 are bids of A, 102 and 103 its asks. 105 is a bid of B.
REST = [place("A", 0, 49990, 1000), place("A", 0, 49980, 2000), place("A", 1, 50010, 3000), place("A", 1, 50020, 4000),
        place("A", 0, 49970, 5000), place("B", 0, 49960, 1000)]
BRACKET = [*REST, "child 100 102 103", "peer 102 103"]
# 100 is a bid of A. 101 and 102 are its stop loss and take profit.
STORED = [place("A", 0, 49990, 1000), stored("A", 1, 48900, 1000, 49000, 1), stored("A", 1, 50900, 1000, 51000, 0)]
# A is long 1000. 102 and 103 can only reduce that. More than 1000 in all would cancel the older one.
LONG = [place("B", 1, 50000, 1000), place("A", 0, 50000, 1000)]
EXITS = [place("A", 1, 50010, 500, 1), place("A", 1, 50020, 500, 1)]
sell = lambda price, lots, user="C", tif=2: place(user, 1, price, lots, 0, tif)  # noqa: E731
buy = lambda price, lots, user="C", tif=2: place(user, 0, price, lots, 0, tif)  # noqa: E731
CASES = {
    "parent": [*BRACKET, sell(49990, 1000)],
    "parent-in-two-parts": [*BRACKET, sell(49990, 400), sell(49990, 600)],
    "parent-then-child": [*BRACKET, sell(49990, 1000), buy(50010, 3000)],
    "child": [*BRACKET, buy(50010, 3000)],
    "child-in-two-parts": [*BRACKET, buy(50010, 1000), buy(50010, 2000)],
    "child-part-then-cancel": [*BRACKET, buy(50010, 1000), "cancel A 100"],
    "peers": [*REST, "peer 100 101", sell(49990, 1000)],
    "peers-in-one-sweep": [*REST, "peer 100 101", sell(49970, 4000)],
    "peers-part": [*REST, "peer 100 101", sell(49990, 1), sell(49980, 1500)],
    "parent-and-child-in-one-sweep": [*REST, "child 100 101", "child 101 104", sell(49970, 4000)],
    "chain-middle": [*REST, "child 101 100", "child 100 104", sell(49990, 1000)],
    "own-order": [*BRACKET, sell(49990, 1000, "A")],
    "own-child": [*BRACKET, buy(50010, 500, "A")],
    "taker-rests": [*BRACKET, sell(49990, 1500), buy(49990, 500, "B")],
    "taker-ioc": [*BRACKET, sell(49990, 1500, tif=1)],
    "modify-after-part": [*BRACKET, sell(49990, 400), "modify A 100 0 49985 700 2 0 - 0"],
    "modify-parent-into-trade": [*BRACKET, place("B", 1, 50005, 300), "modify A 100 0 50005 1000 2 0 - 1"],
    "modify-parent-fails": [*BRACKET, "modify A 100 0 49985 700 1 0 - 1"],
    "modify-child": [*BRACKET, "modify A 102 1 50015 700 2 0 - 0", "modify A 102 1 50015 700 2 0 - 1"],
    "modify-peer": [*REST, "peer 100 101", "modify A 100 0 49985 700 2 0 - 0", sell(49985, 700)],
    "modify-into-trade": [*BRACKET, "modify C 999 1 49990 1000 2 0 - 1"],
    "reduce-only-peers": [*LONG, *EXITS, "peer 102 103", buy(50010, 500)],
    "reduce-only-peers-part": [*LONG, *EXITS, "peer 102 103", buy(50010, 200), buy(50010, 300)],
    "reduce-only-closed": [*LONG, *EXITS, "child 102 103", sell(50000, 200, "A"), buy(50010, 500)],
    "reduce-only-children": [*LONG, *EXITS, place("A", 0, 49990, 500), "child 104 102 103", "peer 102 103",
                             buy(50010, 500), sell(49990, 500)],
    "stored-children": [*STORED, "child 100 101 102", "peer 101 102", sell(49990, 1000)],
    "stored-children-part": [*STORED, "child 100 101 102", "peer 101 102", sell(49990, 400), sell(49990, 600)],
    "stored-children-part-cancel": [*STORED, "child 100 101 102", "peer 101 102", sell(49990, 400), "cancel A 100"],
    "stored-peer": [*STORED, "peer 100 101", sell(49990, 1000)],
    "stored-parent": [*STORED, "child 101 100", sell(49990, 1000)],
}

# (scenario, address, old byte, new byte, meaning)
CONTROLS = [
    ("peers", 0x5903B04, 0xE8, 0xB8, "the sweep handles the peer (call 0x58f6080)"),
    ("peers", 0x58F649A, 0x0B, 0x0C, "the peer goes with status 11"),
    ("peers-in-one-sweep", 0x58F63F5, 0x74, 0x75, "a peer that is filled in the same sweep is not cancelled"),
    ("parent", 0x58E65F2, 0x00, 0x01, "the children lose their parent"),
    ("chain-middle", 0x58E5448, 0x74, 0xEB, "the filled order leaves the list of its parent"),
]


class Linked(rt.TriggerWorld):
    link_fields, links = ew.World.link_fields, ew.World.links

    def stored_line(self, who, row):
        keep = self.b(row + 0x20, 0x38)  # the base reader refuses links
        self.memory.put_bytes(row + 0x20, bytes(0x38))
        try:
            return super().stored_line(who, row)
        finally:
            self.memory.put_bytes(row + 0x20, keep)

    def description(self, d, closed):
        """The children of the order that are open then: their number at +0x40. The base reader wants none."""
        count = self.q(d + 0x40)
        self.words(d + 0x40, 0)
        try:
            line = super().description(d, closed)
        finally:
            self.words(d + 0x40, count)
        return line + (f" children {count}" if count else "")

    def state(self):
        out = super().state()
        oids = [self.q(a + 8) for a in self.index_rows(self.B, 24)] + [self.q(a) for _, a in self.stored_rows()]
        rows = [(oid, *self.links(oid)) for oid in sorted(oids)]
        return out + ["links %d %s %s %s" % row for row in rows if row[1:] != ("-", "-", "-")]

    def transact(self, op):
        kind, *f = op.split()
        if kind == "peer":
            for a, b in (f, f[::-1]):
                self.words(self.link_fields(int(a))[1], 1, int(b))
        elif kind == "child":  # child <parent> <child>...
            ids = [int(v) for v in f[1:]]
            at = self.new(8 * len(ids))
            self.live[at] = 8 * len(ids)
            self.words(at, *ids)
            self.words(self.link_fields(int(f[0]))[2], len(ids), at, len(ids))
            for oid in ids:
                self.words(self.link_fields(oid)[0], 1, int(f[0]))
        else:
            return super().transact(op)
        return []


def run(job):
    name, patches = job
    w = Linked(x.load_image(), patches)
    w.build([r.USERS[c] for c in "ABC"], cash=CASH)
    lines = [f"scenario {name} ABC {CASH} 0"]
    for op in CASES[name]:
        lines.append("> " + op)
        try:
            lines += w.transact(op)
        except Exception as error:
            if patches is None:
                raise RuntimeError(f"{name}: {op}: {error!r}") from error
            return [*lines, "stops: " + type(error).__name__], w.steps
    return lines, w.steps


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    require(hashlib.sha256(x.load_image().blob).hexdigest() == TARGET, "node #115")
    image = x.load_image()
    for _, at, old, _, _ in CONTROLS:
        require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, [(name, None) for name in CASES]))
        turned = list(pool.map(run, [(name, {at: new}) for name, at, _, new, _ in CONTROLS]))
    text = "".join("\n".join(lines) + "\n" for lines, _ in out)
    if save:
        VECTORS.write_text(text)
    require(VECTORS.read_text() == text, "vector drift")
    plain = {name: lines for name, (lines, _) in zip(CASES, out)}
    for (name, at, _, _, why), (lines, _) in zip(CONTROLS, turned):
        rows = [(a, b) for a, b in zip_longest(plain[name], lines) if a != b]
        require(rows, f"undetected {at:#x}")
        print(f"control {at:#x} in {name} detected: {why}; first change: {rows[0][0]!r} -> {rows[0][1]!r}")
    print(f"{len(CASES)} scenarios, {text.count('> ')} operations match, {sum(n for _, n in out)} instructions")


if __name__ == "__main__":
    main()
