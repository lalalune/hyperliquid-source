"""Whole runs of the action setGlobal, 0x54358a0 of node #115, and of the repetition of its price
update for a stale oracle, on a market with positions, resting orders and trigger orders.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import struct
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
VECTORS = HERE.parents[2] / "src/exchange/tests/data/set_global_115.tsv"
spec = importlib.util.spec_from_file_location("prices", ITEMS / "RE-010-i3919-perp-price-update/verify.py")
prices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prices)
act, whole, world, x, day, require = prices.act, prices.whole, prices.world, prices.x, prices.day, prices.require
place, stored, NONE = act.place, act.stored, act.NONE

SET_GLOBAL = 0x54358A0  # (out, &action, &user, exchange)
APPLY = 0x54DF490  # (out, exchange, update, stale)
CLONE = 0x5644710  # (out, &update, &flag)
CHAIN = 0x170A
SNAPSHOTS, HISTORY, SCALARS = 0x4A78, 0x48E8, (0x7A0, 0x7A8)
UPDATE, UPDATED = 0x4488, 0x4FC  # Of the exchange and of the clearinghouse.
# The copies for the state without the WIDTH bytes at HOLE: setGlobal, the update, then the places in it
# that this script watches.
HOLE, WIDTH, SIZE = 0x7C0, 0xB70, 0x9000
COPIES = {
    "0x5434da0": {SET_GLOBAL: 0x5434DA0, APPLY: 0x54DF000, "ACTIVATE": 0x58F1C20, "ACTIVATED": 0x54D752D,
                  "LIQUIDATE": 0x54DC210, "PUBLISH": 0x593A7A0},
    "0x2830710": {SET_GLOBAL: 0x2830710, APPLY: 0x2BFA920, "ACTIVATE": 0x23E0EF0, "ACTIVATED": 0x2BF4ADB,
                  "LIQUIDATE": 0x2BF8D70, "PUBLISH": 0x2419810},
}
FLOATTIDF = (0x63F00D0, 0x63F00DD, 0x63F0186, 0x63F0193)  # 128-bit integers to double.
NAME = "ABC"
ALL = prices.ALL


def cases():
    quiet = prices.GIVEN
    return {
        "orders": (ALL, ["26 A 4.8/4.8 - - -", "29 A 4.8/4.7 - - -", "40 A 5.2/5.3 - - -"]),
        "rise": (ALL, ["26 A 5/5.11 - - -", "27 A 5/5.12 - - -", "28 A 5/4.7 - - -"]),
        "absent prices": (quiet, ["26 A 5/- - - -", "27 A -/5.01 - - -", "28 A -/- - - -", "29 A 4.9/4.9 ABC=4.95 - -"]),
        "external price": (quiet, ["26 A 5/5 ABC=4.7 - -", "27 A 5/5 AAA=1;ABC=4.8;ZZZ=9 - -", "28 A 5/5 ETH=x - -"]),
        "halted": (ALL + ["halted 0"], ["26 A 4.8/4.8 - - -", "27 A -/- - - -", "28 A 0.00000001/- - - -"]),
        "rounding": (quiet, ["26 A 4.99995/5.00005 - - -", "27 A 5.00015/4.99985 ABC=5.123456 - -", "28 A 05.0/+5.0 - - -",
                             "29 A 0.00001/0.00004 - - -", "30 A 0.00005/0.00006 - - -", "31 A 5e0/50e-1 - - -"]),
        "large prices": (quiet, ["26 A 1000000000000000/5 - - -", "27 A 99999999999999999999999/5 - - -", "28 A 1e40/5 - - -",
                                 "29 A 5/5 ABC=1e30 - -",
                                 "30 A 5/5 ABC=0.00001 - -"]),
        "bad texts": (quiet, ["26 A 0/5 - - -", "26 A 5/0 - - -", "26 A -1/5 - - -", "26 A 5/-0.0 - - -", "26 A ''/5 - - -",
                              "26 A abc/5 - - -", "26 A 5/nan - - -", "26 A 5/inf - - -", "26 A 5*101/5 - - -", "26 A 5/5*101 - - -",
                              "26 A 0*99/5 - - -", "26 A 5/5 ABC=0 - -", "26 A 5/5 ABC=-3 - -", "26 A 5/5 ABC=q - -",
                              "26 A 5/5 ABC=5*101 - -", "26 A 5/5 B*101=5 - -", "26 A 5/5 B*100=5 - -", "26 A 5/5 ''=5 - -"]),
        "order of the checks": (quiet, ["26 B 5/5 - - -", "26 B q/5 - - -", "26 B none - - -", "26 A none - - -", "26 A 5/5;5/5 - - -",
                                        "26 A 5/5;5/0 - - -", "26 A q/5 ABC=0 - -", "26 A 0/q - - -", "26 B none ABC=q - -"]),
        "no epoch": (quiet + ["epoch 8"], ["26 A 5/5 - - -", "26 A none - - -"]),
        "scalars": (quiet, ["26 A 5/5 - 1 20", "27 A 5/5 - 1.001 20.01", "28 A 5/5 - 1.5 30", "29 A 5/5 - - 31", "30 A 5/5 - 0.9 -",
                            "40 A 5/5 - 1 20", "41 A 5/5 - 1.0000001 1e-7"]),
        **{f"scalars, chain {n}": (quiet + [f"chain {n}"], ["26 A 5/5 ABC=5 1 20", "27 A 9/9 ABC=9 1.5 30"]) for n in range(1, 4)},
        "bad scalars": (quiet, ["26 A 4.9/4.9 - 1 20", "27 A 4.8/4.8 - 0 21", "28 A 4.9/4.9 - 1.001 0", "29 A 4.8/4.8 - q 20.01",
                                "30 A 4.9/4.9 - 1.002 q", "31 A 4.8/4.8 - 5*101 20.02", "32 A 4.9/4.9 - 1.003 -4", "33 A 4.8/4.8 - '' 20.03",
                                "34 B 4.8/4.8 - 1.004 20.04"]),
        "history": (quiet + ["history 99 0"], ["500 A 5/5 - - -", "501 A 5/5 - - -", "502 A 4.9/4.9 - - -"]),
        "history, long": (quiet + ["history 101 0"], ["300 A 5/5 - - -", "301 A 5/5 - - -", "302 A 5/5 - - -", "20000 A 5/5 - - -"]),
        "too much interest": (quiet, ["26 A 1000000000/5 - - -", "27 A 100000000000/5 - - -", "28 A 5/100000000000 ABC=100000000000 - -",
                                      "29 A 100000000000/- - - -", "30 A 0.00001/100000000000 - - -"]),
        # As 0x54b1036..0x54b1127 in begin_block.
        "repeated update": (ALL, ["26 A 4.95/5 ABC=5.05 - -", "refresh 41", "refresh 61", "62 A 4.8/- - - -", "refresh 80",
                                  "81 A 4.7/4.7 - - -", "refresh 100", "refresh 120"]),
        "repeated update, trades": (ALL, ["26 A 5/5.11 - - -", "refresh 40", "refresh 60", "61 A 4.6/4.6 - - -", "refresh 80"]),
        "repeated update, no trigger orders": (quiet, ["26 A 4.9/4.95 ABC=4.8 - -", "refresh 37", "refresh 61", "62 A 4.8/- - - -", "refresh 80"]),
        "repeated update, refused prices": (quiet, ["26 A 5/100000000000 - - -", "refresh 40", "41 B 4/4 - - -", "refresh 60"]),
    }


CASES = cases()
CONTROLS = [
    ("order of the checks", 0x5435D2E, 0x84, 0x85, "only a sender that signs for a validator of the epoch changes prices"),
    ("bad texts", 0x5435AD3, 0x65, 0x66, "a name of an external price has at most 100 bytes"),
    ("scalars", 0x5435E55, 0x01, 0x00, "nativePx is written first, and to +0x7a8"),
    ("history", 0x54DF5E3, 0x64, 0x63, "100 rows of history stay"),
    ("bad scalars", 0x53811C1, 0x65, 0x66, "a single price has at most 100 bytes"),
    ("repeated update", 0x54CFDEE, 0x85, 0x84, "a repetition keeps the update and its time"),
]


def text(token):
    """`-` is absent, `''` is empty and `9*101` is a long text."""
    if token == "-":
        return None
    if token == "''":
        return ""
    if "*" in token:
        unit, count = token.split("*")
        return unit * int(count)
    return token


class Global(prices.Prices):
    def step(self, row):
        if row.op == "bsr" and row.va in FLOATTIDF and self.get(row.b, row.width) == 0:
            self.zf = True  # The register keeps its value, as the code expects.
            return row.va + row.size
        return super().step(row)

    def string(self, at, value):
        if value is None:
            self.words(at, NONE, 0, 0)
        else:
            raw = value.encode()
            self.words(at, len(raw), self.new(max(1, len(raw)), raw or b"\0"), len(raw))

    def globals(self):
        """The validators of the epoch, the name of the market and the empty history."""
        row = self.zero(0x68)
        self.memory.put_bytes(row + 0x40, world.USERS["A"])
        epoch = self.zero(0x38)
        self.words(epoch, 7, 1, row, 0, 1)
        self.words(self.S + SNAPSHOTS, 1, epoch, 0, 1)
        self.words(self.S + SNAPSHOTS + 0x58, 7)
        self.string(self.q(self.CH + 8), NAME)
        self.words(self.S + HISTORY, 0, 8, 0, 0)
        for kind, *f in self.late:
            f = [int(v) for v in f]
            if kind == "chain":
                self.memory.write(self.S + CHAIN, 1, f[0])
                continue
            if kind == "epoch":
                self.words(self.S + SNAPSHOTS + 0x58, f[0])
                continue
            ring = self.zero(40 * f[0])
            self.live[ring] = 40 * f[0]
            for i in range(f[0]):
                row = self.zero(96)
                self.live[row] = 96
                self.words(row, 1), self.words(row + 32, 2), self.words(row + 64, 3)
                self.words(ring + 40 * i, day.TODAY0 | (f[1] + i) << 32, 0, 1, row, 1)
            self.words(self.S + HISTORY, f[0], ring, 0, f[0])

    def place_all(self, operations):
        """Also `history <count> <first second>`, one row for each second, and `epoch <active epoch>`."""
        mine = ("history", "epoch", "chain")
        super().place_all([o for o in operations if o.split()[0] not in mine])
        self.late = [o.split() for o in operations if o.split()[0] in mine]

    def refresh(self, now):
        self.words(self.S + 0x60, day.TODAY0 | int(now) << 32)
        update, out = self.zero(0x68), self.zero(0x80)
        self.call(CLONE, (update, self.S + UPDATE, self.S + UPDATE + 0x48))
        self.memory.write(update + 0x48, 1, self.u(self.S + UPDATE + 0x48, 1))
        self.words(update + 0x50, 0, 8, 0)
        self.blocks, self.lines, self.raw = [], [], []
        self.call(APPLY, (out, self.S, update, 1))
        lines, self.lines, self.blocks = self.lines, [], None
        require(self.u(out, 2) == 0x1A2, "no error")
        return self.reply("reply refresh ok", out + 8, lines)

    def reply(self, first, warnings, lines):
        out = [first]
        for i in range(self.q(warnings + 0x10) if warnings else 0):
            at = self.q(warnings + 8) + 24 * i
            out.append("warning " + self.b(self.q(at + 8), self.q(at + 16)).decode())
        return [*out, *lines, *self.state(), *self.market(), *self.kept()]

    def set_global(self, line):
        now, user, pxs, external, usdt, native = line.split()
        self.words(self.S + 0x60, day.TODAY0 | int(now) << 32)
        rows = [] if pxs == "none" else [row.split("/") for row in pxs.split(";")]
        action = self.zero(0x68)
        table = self.zero(48 * max(1, len(rows)))
        for i, row in enumerate(rows):
            for k in range(2):
                self.string(table + 48 * i + 24 * k, text(row[k]))
        self.words(action, len(rows), table, len(rows))
        rows = [] if external == "-" else [row.split("=") for row in external.split(";")]
        table = self.zero(48 * max(1, len(rows)))
        for i, row in enumerate(rows):
            for k in range(2):
                self.string(table + 48 * i + 24 * k, text(row[k]))
        self.words(action + 0x18, len(rows), table, 0, len(rows))
        self.string(action + 0x38, text(usdt))
        self.string(action + 0x50, text(native))
        out = self.zero(0x80)
        self.blocks, self.lines, self.raw = [], [], []
        self.call(SET_GLOBAL, (out, action, self.new(20, world.USERS[user]), self.S))
        lines, self.lines, self.blocks = self.lines, [], None
        kind = self.u(out, 1)
        require(kind in (0xC, 0xF), f"reply {kind}")
        if kind == 0xF:
            return self.reply(f"reply global {self.u(out + 0x10, 2):#x}", None, lines)
        return self.reply("reply global ok", out + 8, lines)

    def updated(self):
        return [self.u(self.CH + UPDATED + 4 * k, 4) for k in range(3)]

    def kept(self):
        out = []
        for k in range(3):
            at = self.S + UPDATE + 24 * k
            rows = [f"{self.q(self.q(at + 8) + 16 * i)}:{self.q(self.q(at + 8) + 16 * i + 8)}" for i in range(self.q(at + 16))]
            out += [f"update {k} " + " ".join(rows)] if rows else []
        out.append("updated " + ("-" if self.updated() == self.before else "/".join(map(str, self.updated()))))
        out += ["scalars " + " ".join(str(self.q(self.S + at)) for at in SCALARS)]
        cap, rows, head, count = (self.q(self.S + HISTORY + 8 * i) for i in range(4))
        out.append(f"history {count}")
        for i in sorted({0, count - 1}) if count else ():
            row = rows + 40 * ((head + i) % cap)
            require(self.q(row + 0x20) == 1, "one asset")
            px = self.q(row + 0x18)
            out.append("history " + "/".join(str(self.u(row + 4 * j, 4)) for j in range(3)) + " "
                       + " ".join(str(self.q(px + 32 * k)) for k in range(3)))
        return out


class Copy(Global):
    """The runs again with a copy of the code for the other state layout. The state moves there for the calls."""

    code = None

    def call(self, function, args):
        if function not in self.code or self.blocks is None:
            return super().call(function, args)
        first, second = self.S, self.zero(SIZE)
        parts = ((first, second, HOLE), (first + HOLE + WIDTH, second + HOLE, SIZE - HOLE - WIDTH))
        for old, new, size in parts:
            self.memory.put_bytes(new, self.b(old, size))
        names = [(act if name == "PUBLISH" else prices, name) for name in self.code if isinstance(name, str)]
        kept = [getattr(module, name) for module, name in names]
        for module, name in names:
            setattr(module, name, self.code[name])
        self.S = second
        out = super().call(self.code[function], [second if a == first else a for a in args])
        self.S = first
        for (module, name), at in zip(names, kept):
            setattr(module, name, at)
        for old, new, size in parts:
            self.memory.put_bytes(old, self.b(new, size))
        return out

    def activated(self, out):
        super().activated(self.out)

    def step(self, row):
        if self.blocks is not None and row.va == prices.ACTIVATE:
            self.out = self.regs[x.RDI]
        return super().step(row)


def run(job):
    name, patches, *copy = job
    operations, updates = CASES[name]
    whole.Whole = Copy if copy else Global
    Copy.code = COPIES[copy[0]] if copy else None
    w = whole.build(x.load_image(), (), False, patches)
    for at in act.SINK:
        w.declare(at, NONE.to_bytes(8, "little"))
    w.words(w.S + act.BAND, act.bits(0.25))
    w.place_all(operations)
    w.words(w.CH + 0x10, 1)
    w.words(w.CH + 0x50, 0)
    w.globals()
    w.before = w.updated()
    first = w.steps
    out = [f"scenario {name.replace(', ', '-').replace(' ', '-')} {act.USERS} {w.cash} 0", "> external 0 20",
           f"> day {day.TODAY0}", "> written 5", *("> " + o for o in operations)]
    try:
        for line in updates:
            repeat = line.startswith("refresh ")
            out.append("> " + line if repeat else "> global " + line)
            out += w.refresh(line.split()[1]) if repeat else w.set_global(line)
    except Exception as error:
        if not patches:
            print("\n".join(out[-6:]), hex(w.last))
            raise
        out.append(f"stops at {w.last:#x}: {type(error).__name__}")
    return out, w.steps - first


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
        others = {copy: list(pool.map(run, [(name, None, copy) for name in CASES])) for copy in COPIES}
    plain_runs = dict(zip(CASES, out))
    lines = "\n".join("\n".join(lines) for lines, _ in plain_runs.values()) + "\n"
    if save:
        VECTORS.write_text(lines)
    require(VECTORS.read_text() == lines, f"{VECTORS.name} differs")
    print(f"{len(plain_runs)} runs with {lines.count(chr(10) + 'reply global')} actions and "
          f"{lines.count(chr(10) + 'activated')} activations match, "
          f"{sum(steps for _, steps in plain_runs.values())} instructions")
    for copy, rows in others.items():
        for name, (lines, _) in zip(CASES, rows):
            require(lines == plain_runs[name][0], f"{copy} differs in {name}")
        print(f"the copy {copy} for the other layout: the same lines, {sum(steps for _, steps in rows)} instructions")
    for (name, at, _, _, why), (lines, _) in zip(CONTROLS, out[len(plain_runs):]):
        require(lines != plain_runs[name][0], f"undetected {at:#x}")
        changed = next((b for a, b in zip(plain_runs[name][0], lines) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {changed[:90]}")


if __name__ == "__main__":
    main()
