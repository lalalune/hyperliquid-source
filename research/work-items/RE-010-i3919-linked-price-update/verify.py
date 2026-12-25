"""setGlobal of node #115, 0x54358a0, on a market whose trigger orders have parents, peers and children.

  python3 -B verify.py          # compare with the vectors, repeat with both copies, then the controls
  python3 -B verify.py --save   # rewrite the vectors

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
VECTORS = HERE.parents[2] / "src/exchange/tests/data/linked_prices_115.tsv"
spec = importlib.util.spec_from_file_location("sg", ITEMS / "RE-010-i3919-set-global/verify.py")
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)
sys.path.insert(0, str(ITEMS / "RE-006-i3915-linked-orders"))
import replay_linked  # noqa: E402

x, whole, require = sg.x, sg.whole, sg.require
LINKS = ("peers", "children")


def place(user, side, px, lots, kind=2, reduce_only=0):
    return f"place {user} {side} {px} {lots} {kind} {reduce_only} - 0"


def peers(user, one, two):
    return f"peers {user} {one} {two}"


def children(user, parent, *ids):
    return f"children {user} {parent} " + ",".join(map(str, ids))


def pair(user, first, lots=600, up=51000, down=49000, side=1, parent=None, market=1):
    """A take-profit and a stop-loss order, `first` and the next ID."""
    limit = 46000 if side else 54000
    profit, stop = (up, down) if side else (down, up)
    out = [place(user, side, limit, lots, f"t{profit}/{market}/0", 1), place(user, side, limit, lots, f"t{stop}/{market}/1", 1),
           peers(user, first, first + 1)]
    return out + ([children(user, parent, first, first + 1)] if parent is not None else [])


def cases():
    """Orders are in units of the book, 50000 for 5 USD. `setGlobal` has prices in USD."""
    long = [place("B", 1, 50000, 600), place("A", 0, 50000, 600)]  # A long 600. The next ID is 102.
    bids = [place("B", 0, 49900 - 100 * i, 300) for i in range(4)]
    asks = [place("B", 1, 50100 + 100 * i, 300) for i in range(4)]
    group = [place("A", 0, 49950, 600), *pair("A", 101, parent=100)]
    fall, rise = ["26 A 4.8/4.8 - - -", "27 A 4.7/4.7 - - -"], ["26 A 5.2/5.2 - - -", "27 A 5.3/5.3 - - -"]
    rows = {
        "stop": ([*long, *pair("A", 102), *bids, *asks], fall),
        "profit": ([*long, *pair("A", 102), *bids, *asks], rise),
        "stop without bids": ([*long, *pair("A", 102)], fall),
        # Both peers are selected before the first is activated.
        "both at once": ([*long, *pair("A", 102, up=48500, down=49600), *bids, *asks], fall),
        "both at once, no fill": ([*long, *pair("A", 102, up=48500, down=49600), place("B", 0, 40000, 300), *asks], fall),
        "both at once, limit": ([*long, *pair("A", 102, up=48500, down=49600, market=0), place("B", 0, 49000, 210), *asks], fall),
        "both at once, flat": ([place("C", 0, 40000, 600), *pair("A", 101, up=48500, down=49600), *bids, *asks], fall),
        "one refused": ([place("C", 0, 40000, 600), *pair("A", 101), *bids, *asks], fall),
        "halted": ([*long, *pair("A", 102, up=48500, down=49600), *bids, *asks, "halted 0"], fall),
        "halted parent": ([place("A", 0, 49000, 600, "t49500/0/0"), *pair("A", 101, parent=100), *bids, *asks, "halted 0"], fall),
        "waiting children": ([*group, place("B", 0, 49900, 600), *asks], fall),
        "parent partly filled": ([*group, place("B", 1, 49950, 210), place("B", 0, 49900, 600), *asks], fall),
        "parent filled": ([*group, place("B", 1, 49950, 600), *bids, *asks], fall),
        # The activated order of C fills A's resting parent, whose children the same update has seen waiting.
        "parent filled by an activation": ([place("C", 0, 50000, 600), place("B", 1, 50000, 600), place("C", 1, 46000, 600, "t49500/1/1", 1),
                                            place("A", 0, 49950, 600), *pair("A", 104, parent=103), place("B", 0, 40000, 300), *asks], fall),
        "stored parent": ([place("A", 1, 48500, 600, "t49500/0/1"), *pair("A", 101, side=0, up=52000, down=47600, parent=100), *bids, *asks], fall),
        "stored parent rests": ([place("A", 1, 49950, 600, "t49500/0/1"), *pair("A", 101, side=0, up=52000, down=47600, parent=100), *bids, *asks], fall),
        "stored parent and child": ([place("A", 1, 46000, 600, "t49500/1/1"), *pair("A", 101, side=0, up=49400, down=49300, parent=100), *bids, *asks], fall),
        "position closed by another": ([*long, *pair("A", 102, up=52000, down=49500), place("A", 1, 46000, 600, "t49400/1/1", 1), *bids, *asks], fall),
        "two users": ([*long, place("B", 1, 50000, 600), place("C", 0, 50000, 600), *pair("A", 104), *pair("C", 106), *bids, *bids, *asks], fall),
        "repeated": ([*long, *pair("A", 102, market=0), *bids, *asks], ["26 A 4.995/4.995 - - -", "refresh 40", "41 A 4.8/4.8 - - -", "refresh 80"]),
    }
    for seed in range(20):
        r = random.Random(39_190 + seed)
        ops, oid = list(long), 102
        for side, px in ((0, 49950), (1, 50050)):
            for i in range(3):
                ops.append(place("B", side, px + (50 * i if side else -50 * i), r.choice((300, 500, 900))))
                oid += 1
        for _ in range(r.randrange(3, 6)):
            user, side = r.choice("AAC"), r.randrange(2)
            if r.random() < 0.5:
                near = (49990, 50010)[side]
                kind = r.choice((2, "t50200/0/1", "t49500/1/1", "t49700/0/0"))
                ops.append(place(user, side, near, r.choice((300, 600)), kind))
                ops += pair(user, oid + 1, r.choice((300, 600)), r.randrange(50300, 51500, 100), r.randrange(48500, 49800, 100),
                            1 - side, oid, r.choice((1, 1, 0)))
                oid += 3
            else:
                ops += pair(user, oid, r.choice((300, 600)), r.randrange(50300, 51500, 100), r.randrange(48500, 49800, 100), side,
                            None, r.choice((1, 1, 0)))
                oid += 2
        now, updates = 25, []
        for _ in range(6):
            now += r.choice((1, 2, 5, 21))
            px = r.randrange(48000, 52001, 100)
            mark = px + r.choice((0, 0, -200, 200))
            updates.append(f"{now} A {px / 10000:g}/{mark / 10000:g} - - -")
        rows[f"random {seed}"] = (ops, updates)
    return rows


CASES = cases()
# (run, address, old byte, new byte, what it shows)
CONTROLS = [
    ("stop", 0x58F604E, "e8", "a9", "the peer of an order that fills is cancelled"),
    ("one refused", 0x58F144E, "e8", "a9", "a refused order leaves its peer"),
]


class Linked(replay_linked.LinkedWorld):
    """The links of the orders, before the readers of the price runs. No order has a builder."""

    fee = None

    def transact(self, operation):
        lines = super().transact(operation)
        return ["reply ok", *lines] if operation.split()[0] in LINKS else lines


class Global(sg.Global, Linked):
    pass


class Copy(sg.Copy, Linked):
    pass


def run(job):
    sg.CASES, sg.Global, sg.Copy = CASES, Global, Copy
    return sg.run(job)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == whole.TARGET, "node #115")
    for _, at, old, _, _ in CONTROLS:
        require(image.blob[image.offset(at)] == int(old, 16), f"byte at {at:#x}")
    jobs = [(name, None) for name in CASES] + [(name, {at: int(new, 16)}) for name, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
        others = {copy: list(pool.map(run, [(name, None, copy) for name in CASES])) for copy in sg.COPIES}
    plain = dict(zip(CASES, out))
    lines = "\n".join("\n".join(rows) for rows, _ in plain.values()) + "\n"
    if save:
        VECTORS.write_text(lines)
    require(VECTORS.read_text() == lines, f"{VECTORS.name} differs")
    count = lambda start: sum(line.startswith(start) for line in lines.splitlines())
    print(f"{len(plain)} runs with {count('reply global')} actions, {count('reply refresh')} repeated updates, "
          f"{count('activated')} activations and {count('link ')} lines of links match, {sum(n for _, n in plain.values())} instructions")
    for copy, rows in others.items():
        for name, (other, _) in zip(CASES, rows):
            require(other == plain[name][0], f"{copy} differs in {name}")
        print(f"the copy {copy} for the other layout: the same lines, {sum(n for _, n in rows)} instructions")
    for (name, at, _, _, why), (changed, _) in zip(CONTROLS, out[len(plain):]):
        require(changed != plain[name][0], f"undetected {at:#x}")
        line = next((b for a, b in zip(plain[name][0], changed) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {line[:90]}")


if __name__ == "__main__":
    main()
