#!/usr/bin/env python3
"""The halt of a perpetual market with orders and positions (0x54c9c70) of node #115.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors first

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
VECTORS = HERE.parents[2] / "src/exchange/tests/data/halt_market_115.tsv"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


active = load("active", "RE-008-i3919-begin-block-active-run/verify.py")
linked = load("linked", "RE-010-i3919-linked-trades/verify.py")
whole, world, x, require = active.whole, active.world, active.x, active.require
require(linked.r is world, "one replay module")
place, stored = active.place, active.stored

HALT = 0x54C9C70  # (&mut Exchange, asset)
FILLS = 0x54C9E6A  # The fills of 0x4473440 are at [rsp+0xe8], their number at [rsp+0xf0].
LEVERAGE = 0x447C7D0  # updateLeverage
INSERT = 0x51D4920  # The insertion into the halted set.
HALTED = 0x4C8
CASH = 100_000_000
ZERO = bytes(20)
OPEN, REST, TRIGGERS = active.OPEN, active.REST, active.TRIGGERS
CASES = {
    "empty": [],
    "orders": REST,
    "orders and triggers": REST + TRIGGERS,
    "positions": OPEN,
    "positions, higher price": [*OPEN, "mark 50100"],
    "positions, lower price": [*OPEN, "mark 49000"],
    "all": [*OPEN, *REST, *TRIGGERS, "mark 50100"],
    "owners with orders": [*OPEN, place("A", 0, 49000, 100), place("B", 1, 51000, 200), place("C", 0, 48000, 50), "mark 50020"],
    "reduce only": [*OPEN, "place A 0 49000 400 2 1 - 0", "place B 1 51000 600 2 1 - 0", "mark 49990"],
    "triggers without orders": [stored("E", 1, 49000, 300, 49500, 1), place("D", 0, 49990, 300), stored("A", 0, 50900, 300, 50500, 1)],
    "one user, both sides": [place("E", 1, 50020, 210), place("E", 0, 49900, 220), place("E", 1, 50010, 230),
                             place("E", 0, 49950, 240), stored("E", 1, 49000, 300, 49500, 1), place("E", 1, 50030, 250)],
    "client numbers": [*OPEN, "place D 0 49000 100 2 0 " + "0b" * 16 + " 0", "place D 0 49100 100 2 0 " + "0a" * 16 + " 0"],
    "short below zero": [*OPEN, "mark 250000"],
    "longs at price 1": [*OPEN, "mark 1"],
    "isolated": ["leverage A i 5", "leverage B i 10", *OPEN, "mark 50100"],
    "isolated, lower price": ["leverage A i 5", "leverage B i 10", *OPEN, "mark 48000"],
    "isolated short below zero": ["leverage A i 5", *OPEN, "mark 90000"],
    "other leverage": ["leverage A c 3", "leverage C c 7", *OPEN, *REST, "mark 50100"],
    "closed before": [*OPEN, place("A", 0, 50000, 400), place("C", 1, 50000, 400), "mark 50100"],
    "links to a later parent": [*REST, "child 105 104", "child 101 100"],
    "links": [*REST, "child 100 101 102", "peer 101 102"],
    "links between users": [*OPEN, *REST, "peer 103 104", "peer 105 106"],
    "links of triggers": [place("E", 0, 49000, 300), stored("E", 1, 48000, 300, 48500, 1), stored("E", 1, 51000, 300, 50900, 0),
                          "child 100 101 102", "peer 101 102"],
    "traded, then rests": [*OPEN, place("F", 0, 50000, 100), place("E", 1, 50000, 250), "mark 50010"],
    "halted before": [*OPEN, *REST, "halted"],
    "twice": [*OPEN, *REST, "mark 50100", "halt"],
}
# (scenario, address, old byte, new byte, meaning)
CONTROLS = [
    ("all", 0x58FAB0F, 0x0C, 0x02, "the status of the orders is 12"),
    ("positions, higher price", 0x44734A6, 0x20, 0x00, "the price is the mark price at +0x20 of the row"),
    ("closed before", 0x4473709, 0x84, 0x85, "a position of size 0 is left out"),
    ("positions", 0x44737E9, 0xC0, 0xC8, "each fill takes the next order number"),
    ("positions", 0x44738CB, 0x3F, 0x3E, "the side of the taker is the sign of the change"),
    ("halted before", 0x54C9D26, 0x84, 0x85, "a halted market is left alone"),
]


class Halt(linked.Linked, active.Active):
    """The world of a begin block with links and leverage."""
    fills_seen = None

    def transact(self, op):
        kind, *f = op.split()
        if kind == "mark":
            self.words(self.q(self.CH + 0x150) + 0x20, int(f[0]))
            return []
        if kind == "leverage":
            reply, user = self.new(0x70, b"\xa5" * 0x70), self.new(20, world.USERS[f[0]])
            self.call(LEVERAGE, (reply, self.CH, user, 0, int(f[1] == "c"), int(f[2])))
            return [f"reply leverage {self.u(reply, 2):#x}", *self.state()]
        if kind == "halted":
            self.call(INSERT, (self.CH + HALTED, 0))
            return []
        if kind == "halt":
            return self.halt()
        return super().transact(op)

    def fill_line(self, a, px_at=0x240):
        """The amount of the fee at +0xb0 is not written where no fee is due (+0x30 is 2)."""
        if self.fills_seen is None:
            return super().fill_line(a, px_at)
        require([self.q(a + 0x30), self.q(a + 0x150)] == [2, 2], "no fee")
        f = super().fill_line(a, px_at).split()
        f[4] = f[8] = "-"
        return " ".join(f)

    def step(self, row):
        if self.fills_seen is not None:
            if row.va == FILLS:
                sp = self.regs[x.RSP]
                at, n = self.q(sp + 0xE8), self.q(sp + 0xF0)
                self.fills_seen += [(self.fill_line(at + 0x278 * i), self.b(at + 0x278 * i, 0x278)) for i in range(n)]
            elif row.va == active.PUBLISH:
                self.publish(self.regs[x.RDI])
        return super().step(row)

    def publish(self, records):
        at, n = self.q(records + 8), self.q(records + 16)
        tags = [self.q(at + 0x2B8 * i) for i in range(n)]
        if set(tags) <= {2, 3}:
            lines, _ = world.World.events(self, records)
            self.lines += lines
            return
        require(tags == [6, 8, 8] * len(self.fills_seen), f"records {tags}")
        for i, tag in enumerate(tags):
            p = at + 0x2B8 * i + 8
            j, side = i // 3, i % 3 - 1
            require(self.fill_line(p, 0x248) == self.fills_seen[j][0], "the record carries the fill")
            if tag == 6:
                require(self.q(p + 0x278) == 1 and self.b(p + 0x280, 0x1B) == bytes(0x19) + b"\1\0", "record 6")
                self.lines.append(f"event fill {j}")
            else:
                require(self.b(p + 0x280, 4) == bytes((3, 0, side, 1)) and self.b(p + 0x284, 32) == bytes(32), "record 8")
                self.lines.append(f"event side {j} {side} {self.q(p + 0x278)}")

    def halted(self):
        at = self.CH + HALTED
        out = []

        def walk(node, height):
            for i in range(self.u(node + 0x62, 2)):
                if height:
                    walk(self.q(node + 0x68 + 8 * i), height - 1)
                out.append(self.q(node + 8 + 8 * i))
            if height:
                walk(self.q(node + 0x68 + 8 * self.u(node + 0x62, 2)), height - 1)

        if self.q(at):
            walk(self.q(at), self.q(at + 8))
        require(len(out) == self.q(at + 16), "the number of halted markets")
        return out

    def entries(self):
        """The entry value of each closed position, at +0x30."""
        out = []
        for a in sorted(self.index_rows(self.CH + 0x60, 0x98), key=lambda a: self.b(a + 0x80, 20)):
            out += [f"entry {self.name(self.b(a + 0x80, 20))} {self.q(p + 0x30)}" for p in self.ring_rows(a, 72) if not self.q(p + 0x18)]
        return out

    def halt(self):
        self.lines, self.fills_seen = [], []
        self.words(self.CH + 0x10, 1)
        number = self.q(self.S + 0x38)
        self.call(HALT, (self.S, 0))
        fills = [line for line, _ in self.fills_seen]
        for i, (_, raw) in enumerate(self.fills_seen):
            q = lambda at: int.from_bytes(raw[at:at + 8], "little")  # noqa: E731
            # No fee (2), no builder, the same new number on both sides, price and value.
            require([q(0x30), q(0x150), q(0xF0), q(0x210)] == [2, 2, number + i, number + i], "the sides of a fill")
            require(q(0x240) * q(0x250) == q(0x258) and q(0x248) == 0 and q(0x260) == 0, "the value of a fill")
        out = ["reply halt", *fills, *self.lines]
        self.fills_seen = None
        return [*out, *self.state(), "halted " + ",".join(map(str, self.halted())), *self.entries()]


def run(job):
    name, patches = job
    whole.Whole = Halt
    w = whole.build(x.load_image(), (), True, patches)
    for at in active.SINK:
        w.declare(at, active.NONE.to_bytes(8, "little"))
    w.words(w.S + active.BAND, active.bits(0.25))
    w.events = type(w).events.__get__(w)
    lines = [f"scenario {name.replace(', ', '-').replace(' ', '-')} {active.USERS} {w.cash} 0", f"> day {active.day.TODAY0}"]
    end = "returns"
    try:
        for op in [*CASES[name], "halt"]:
            lines += ["> " + op, *w.transact(op)]
    except Exception as error:
        if not patches:
            raise RuntimeError(f"{name}: {op}: {error!r} at {w.last:#x}") from error
        end = f"stops at {w.last:#x}: {type(error).__name__}"
    return lines, end, w.steps


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == whole.TARGET, "node #115")
    for _, at, old, _, _ in CONTROLS:
        require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    jobs = [(name, None) for name in CASES] + [(name, {at: new}) for name, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    plain = dict(zip(CASES, out))
    text = "".join("\n".join(lines) + "\n" for lines, _, _ in plain.values())
    if save:
        VECTORS.write_text(text, encoding="utf-8")
    require(VECTORS.read_text(encoding="utf-8") == text, f"{VECTORS.name} differs")
    print(f"{len(plain)} markets halted, {sum(steps for _, _, steps in plain.values())} instructions")
    for (name, at, _, _, why), (lines, end, _) in zip(CONTROLS, out[len(plain):]):
        require((lines, end) != plain[name][:2], f"undetected {at:#x}")
        changed = next((b for a, b in zip(plain[name][0], lines) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {changed[:90]}; {end}")


if __name__ == "__main__":
    main()
