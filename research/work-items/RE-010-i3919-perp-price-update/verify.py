"""Whole runs of the price update of a perp DEX, 0x54cfa90 of node #115, on a market with positions,
resting orders, trigger orders and trailing orders.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import random
import struct
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
VECTORS = HERE.parents[2] / "src/exchange/tests/data/perp_prices_115.tsv"
spec = importlib.util.spec_from_file_location("act", ITEMS / "RE-008-i3919-begin-block-active-run/verify.py")
act = importlib.util.module_from_spec(spec)
spec.loader.exec_module(act)
sys.path.insert(0, str(ITEMS / "RE-006-i3915-trailing-activation"))
import replay_trailing  # noqa: E402

whole, world, x, day, require = act.whole, act.world, act.x, act.day, act.require
place, stored = act.place, act.stored

UPDATE = 0x54CFA90  # (out, exchange, dex, &update, stale)
TRAIL = 0x5568A80
ACTIVATE, ACTIVATED = 0x58EF750, 0x54D184D
LIQUIDATE = 0x54DB9A0
LIMIT = 0xA60 + 0xB70  # Trailing orders of an account.
PREMIUMS, AVERAGES = 0x1F8, 0x238
INTEREST = 1_844_674_407_370_955_162  # The least refused price * lots, 0x447c620.
NONE = act.NONE

GIVEN = act.OPEN + act.REST
ALL = GIVEN + act.TRIGGERS + ["trail E 1 200 210 - 1 0"]


def cases():
    # REST has 2460 lots in the book, and the positions of OPEN are 2000 lots.
    alone, held = INTEREST // 2460, INTEREST // 4460
    rows = {
        "most interest": (act.REST, [f"26 {alone} {alone} {alone}", f"27 {alone + 1} 50000 -", f"28 50000 {alone + 1} -",
                                     f"29 50000 50000 {alone + 1}"]),
        "too much interest": (GIVEN, [f"26 {held + 1} {held + 1} {held + 1}", "27 50000 50000 50000"]),
        "halted": (ALL + [stored("A", 1, 49000, 230, 49500, 1)[:-5] + "1 - 1", stored("F", 1, 49005, 230, 49400, 1), "halted 0"],
                   ["26 48000 48000 -", "27 47000 47000 47000", "28 52000 52000 -"]),
        "quiet": (GIVEN, ["26 50000 50000 -", "27 50100 49900 50000", "28 - 50100 -", "29 49000 - -", "30 - - -"]),
        "orders": (ALL, ["26 48000 48000 -", "29 48000 47000 -", "40 52000 53000 -"]),
        "rise": (ALL, ["26 50000 51100 -", "27 50000 51200 -", "28 50000 47000 -"]),
        "windows": (GIVEN, ["26 50500 50500 -", "56 50400 50400 -", "87 50300 50300 -", "88 50200 50200 -",
                            "207 50100 50100 -", "328 50100 50100 -", "329 50100 50100 -"]),
        "old oracle price": (GIVEN, ["25 - 50000 -", "26 - 50000 -", "27 50000 - -", "47 - - -", "48 - - -"]),
        "jumps": (GIVEN, ["26 1 1 1", "27 200000 200000 200000", "28 0 0 0", "29 18446744073709551615 1 -"]),
        "warm premium": (["premium 3f847ae147ae147b 3ff0000000000000 120 24"] + GIVEN, ["26 50000 50000 -", "27 40000 40000 -"]),
        "warm premium, short": (["premium 3f847ae147ae147b 3ff0000000000000 118 24"] + GIVEN,
                                ["26 50000 50000 -", "27 40000 40000 -", "28 40000 40000 -"]),
        "warm premium, one": (["premium 3ff0000000000000 3ff0000000000000 120 24"] + GIVEN, ["26 50000 50000 -"]),
        "warm premium, negative": (["premium bfd0000000000000 3ff0000000000000 120 24"] + GIVEN, ["26 50000 50000 -"]),
        "no asks": ([place("D", 0, 49990, 300), stored("E", 1, 49000, 300, 49500, 1)],
                    ["26 48000 48000 -", "27 48000 48000 48000"]),
        "no orders": ([], ["26 48000 48000 -", "27 48000 48000 -"]),
        "external price": (["external 50000 20"] + ALL, ["26 48000 48000 47000", "27 48000 48000 -", "90 47000 47000 -"]),
        "outside the band": (GIVEN + [stored("E", 1, 38500, 300, 49500, 1)], ["26 49000 48000 60000", "27 49000 48000 -", "90 49000 48000 -"]),
        "too large": (GIVEN + [stored("E", 1, 49000, 100000, 49500, 1), stored("F", 1, 49000, 300, 49400, 1)],
                      ["26 48000 48000 -", "27 48000 48000 -"]),
        "reduce only": (GIVEN + [stored("B", 1, 49000, 900, 49500, 1)[:-5] + "1 - 1", stored("A", 1, 49000, 200, 49500, 1)[:-5] + "1 - 1"],
                        ["26 48000 48000 -", "27 47000 47000 -"]),
        "trailing": (GIVEN + ["trail D 1 100 300 - 1 0", "trail E 0 1000 310 51000 1 0", "trail F 0 800 400 - 0 0"],
                     ["26 52000 52000 -", "27 51000 53500 -", "28 50000 50000 -", "29 49000 49000 -", "30 52000 52000 -"]),
        "same trigger": (GIVEN + [stored(u, 1, 48000, 400, 49500, 1) for u in "FDE"], ["26 48000 48000 -"]),
    }
    for seed in range(24):
        r = random.Random(3919_000 + seed)
        ops = list(act.OPEN)
        for _ in range(r.randrange(4, 9)):
            side = r.randrange(2)
            ops.append(place(r.choice("ABCDEF"), side, 50000 + (1 if side else -1) * r.randrange(1, 90) * 10, r.randrange(22, 90) * 10))
        for _ in range(r.randrange(2, 6)):
            side, kind = r.randrange(2), 1
            trigger = 50000 + (-1 if side else 1) * r.randrange(20, 160) * 10
            limit = trigger + (-1 if side else 1) * r.randrange(0, 80) * 10
            ops.append(stored(r.choice("ABCDEF"), side, limit, r.randrange(22, 80) * 10, trigger, kind))
        if r.random() < 0.6:
            mode = r.randrange(2)
            ops.append(f"trail {r.choice('DEF')} {mode} {r.randrange(30, 300) * (1 if mode else 10)} "
                       f"{r.randrange(23, 60) * 10} - {r.randrange(2)} 0")
        now, updates = 25, []
        for _ in range(6):
            now += r.choice((1, 1, 2, 5, 21, 31, 130))
            px = [str(50000 + r.randrange(-60, 61) * 50) if r.random() < p else "-" for p in (0.85, 0.9, 0.4)]
            updates.append(f"{now} " + " ".join(px))
        rows[f"random {seed}"] = (ops, updates)
    return rows


CASES = cases()
# (run, address, old, new, what it shows)
CONTROLS = [
    ("most interest", 0x447C6D4, 0x19, 0x18, "the bound of price * lots"),
    ("windows", 0x3F15AEC, 0x3E, 0x3F, "the book average has a window of 30 s, not 31"),
    ("quiet", 0x38B7895, 0x87, 0x86, "a premium average starts again only after its window"),
    ("halted", 0x447FA05, 0x74, 0x75, "a halted asset has no book average"),
    ("orders", 0x54D1878, 0xE8, 0xA9, "the records of an activation go to the publisher 0x593b2f0"),
    ("same trigger", 0x54D292E, 0xE8, 0xA9, "the fills of all activations go to the publisher at the end"),
]

plain = x.decode


def decode(read, va):
    """The shared decoder, plus cmpsd with a memory operand and any predicate."""
    raw = bytes(read(va, 16))
    at = 2 if raw[1] & 0xF0 == 0x40 else 1
    if raw[0] != 0xF2 or raw[at:at + 2] != b"\x0f\xc2" or raw[at + 2] >= 0xC0:
        return plain(read, va)
    alone = raw[:at + 1] + b"\x5d" + raw[at + 2:]
    size = plain(lambda a, n: alone[a - va:a - va + n], va).size
    equal = raw[:size] + b"\0" + raw[size + 1:]
    row = plain(lambda a, n: equal[a - va:a - va + n], va)
    return x.Insn(va, row.size, "cmpsd", row.a, row.b, row.width, target=raw[size])


x.decode = decode


class Prices(act.Active, replay_trailing.TrailingWorld):
    def build(self, users):
        act.Active.build(self, users)
        self.words(self.S + LIMIT, 1000)

    def place_all(self, operations):
        kept = self.__dict__.pop("events")
        for operation in operations:
            kind, *f = operation.split()
            if kind == "premium":
                row = self.new(56, struct.pack("<7Q", 0, int(f[0], 16), int(f[1], 16), act.bits(120.0), int(f[2]),
                                               1 << 32 | 0, 0))
                self.memory.put_bytes(row + 40, struct.pack("<4I", day.TODAY0, int(f[3]), 0, 0))
                self.live[row] = 56
                self.words(self.CH + PREMIUMS, 1, row, 0, 1)
                continue
            if kind == "halted":
                node = self.zero(0xC8)  # One key, 0.
                self.memory.write(node + 0x62, 2, 1)
                self.words(self.CH + 0x4C8, node, 0, 1)
                continue
            if kind == "external":
                slot = self.q(self.CH + 0x150) + 0x40
                self.words(slot, int(f[0]))
                self.memory.put_bytes(slot + 16, struct.pack("<3I", day.TODAY0, int(f[1]), 0))
                continue
            reply = self.transact(operation)[0]
            require(reply.startswith(("reply ok", "reply trail ok")) or reply == "reply modify 0x1a2", f"{operation}: {reply}")
        self.events = kept

    def trail(self, user, mode, amount, lots, activation, sell, reduce_only):
        """The entry of this layout."""
        reply, who, spec = self.new(0x70, b"\xa5" * 0x70), self.new(20, user), self.zero(0x30)
        self.words(spec, mode, amount, self.q(self.B + 0x110), lots, activation)
        self.memory.put_bytes(spec + 0x28, bytes([sell, reduce_only]))
        self.call(TRAIL, (reply, self.S, who, spec))
        return reply

    def step(self, row):
        if self.blocks is not None:
            require(row.va != LIQUIDATE, "nobody is liquidated")
            if row.va == ACTIVATE:
                key = self.regs[x.RDX]
                self.who = (self.name(self.b(key + 8, 20)), self.q(key))
            elif row.va == ACTIVATED:
                self.activated(self.regs[x.RSP] + 0xB0)
            elif row.va == act.PUBLISH:
                self.R_fill = lambda j: self.raw[j]
                self.lines += world.World.events(self, self.regs[x.RDI], [self.fill_line(a) for a in self.raw], self.raw)[0]
                # Past the reader of act.Active, which knows no fills.
                return act.Active.__mro__[1].step(self, row)
        return super().step(row)

    def activated(self, out):
        """The result of one activation. The fills of all are published after the last."""
        tag, (who, oid) = self.q(out), self.who
        line = f"activated {who} {oid} "
        if tag < NONE:
            fills = [self.new(0x278, self.b(self.q(out + 8) + 0x278 * i, 0x278)) for i in range(self.q(out + 16))]
            self.raw += fills
            require(self.q(out + 0x38) == oid, "the order keeps its ID")
            self.lines += [f"{line}ok {len(fills)}", *map(self.fill_line, fills)]
        elif tag == NONE:
            self.lines.append(f"{line}error {self.q(out + 8) ^ NONE}")
        elif tag == NONE + 1:
            text = self.b(self.q(out + 0x10), self.q(out + 0x18)).decode()
            self.lines.append(f"{line}price {self.q(out + 8)} {text}")
        else:
            self.lines.append(f"{line}missing {tag - NONE}")

    def market(self):
        row, out = self.q(self.CH + 0x150), []
        for k in range(3):
            at = row + 32 * k
            require(self.q(at + 8) == 0, "the price of the start of the day")
            out.append(f"px {k} {self.q(at)} " + "/".join(str(self.u(at + 16 + 4 * i, 4)) for i in range(3)))
        for name, at in (("premium", PREMIUMS), ("average", AVERAGES)):
            cap, rows, head, count = (self.q(self.CH + at + 8 * i) for i in range(4))
            require(cap != NONE, "a ring")
            for i in range(count):
                row = rows + 56 * ((head + i) % cap)
                key, *values, samples = (self.q(row + 8 * j) for j in range(5))
                time = "/".join(str(self.u(row + 40 + 4 * j, 4)) for j in range(3)) if self.u(row + 40, 4) else "-"
                out.append(f"{name} {key} " + " ".join(f"{v:016x}" for v in values) + f" {samples} {time}")
        return out

    def update(self, text):
        now, *prices = text.split()
        self.words(self.S + 0x60, day.TODAY0 | int(now) << 32)
        u = self.zero(0x68)
        for i, price in enumerate(prices):
            if price == "-":
                self.words(u + 24 * i, 0, 8, 0)
                continue
            row = self.new(16, struct.pack("<2Q", 0, int(price)))
            self.live[row] = 16
            self.words(u + 24 * i, 1, row, 1)
        self.words(u + 0x50, 0, 8, 0)
        out = self.zero(0x80)
        self.blocks, self.lines, self.raw = [], [], []
        self.call(UPDATE, (out, self.S, 0, u, 0))
        lines, self.lines, self.blocks = self.lines, [], None
        return [f"reply prices {self.u(out, 2):#x}", *lines, *self.state(), *self.market()]


def run(job):
    name, patches = job
    operations, updates = CASES[name]
    whole.Whole = Prices
    w = whole.build(x.load_image(), (), False, patches)
    for at in act.SINK:
        w.declare(at, NONE.to_bytes(8, "little"))
    w.words(w.S + act.BAND, act.bits(0.25))
    w.place_all(operations)
    w.words(w.CH + 0x10, 1)
    w.words(w.CH + 0x50, 0)
    first = w.steps
    out = [f"scenario {name.replace(', ', '-').replace(' ', '-')} {act.USERS} {w.cash} 0", "> external 0 20",
           f"> day {day.TODAY0}", "> written 5", *("> " + o for o in operations)]
    try:
        for text in updates:
            out.append("> prices " + text)
            out += w.update(text)
    except Exception as error:
        if not patches:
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
    plain_runs = dict(zip(CASES, out))
    text = "\n".join("\n".join(lines) for lines, _ in plain_runs.values()) + "\n"
    if save:
        VECTORS.write_text(text)
    require(VECTORS.read_text() == text, f"{VECTORS.name} differs")
    updates = text.count("\nreply prices")
    print(f"{len(plain_runs)} runs with {updates} price updates and {text.count(chr(10) + 'activated')} activations match, "
          f"{sum(steps for _, steps in plain_runs.values())} instructions")
    for (name, at, _, _, why), (lines, _) in zip(CONTROLS, out[len(plain_runs):]):
        require(lines != plain_runs[name][0], f"undetected {at:#x}")
        changed = next((b for a, b in zip(plain_runs[name][0], lines) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {changed[:90]}")


if __name__ == "__main__":
    main()
