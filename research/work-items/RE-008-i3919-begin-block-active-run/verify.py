"""Whole runs of begin_block 0x54a9c70 of node #115 on a market with positions and orders.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors and order.txt

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
VECTORS = HERE.parents[2] / "src/exchange/tests/data/begin_block_active_115.tsv"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


whole = load("whole", "RE-008-i3919-begin-block-whole-run/verify.py")
schedule = load("schedule", "RE-008-node115-begin-block-schedule-cancel-reset/verify.py")
for packet in ("modify-whole-call", "trigger-modify"):
    sys.path.insert(0, str(ITEMS / f"RE-006-i3915-{packet}"))
import replay_trigger  # noqa: E402

day, world, x, require = whole.day, whole.world, whole.x, whole.require
require(replay_trigger.r is world, "one replay module")

PUBLISH = 0x593B2F0  # (&mut Vec<event>, .., exchange)
GETENV = (0x64EC6C8, 0x64EE280)
MODIFY = 0x555F0D0  # The twin of 0x555d440 for this layout.
QUOTES, BAND = 0x4638, 0x4220 + 0xB70
NONE = 1 << 63
SINK = (0xB70, 0xC38, 0xD00, 0xE90)  # Absent event lists.
F, U, C, R = "distribute_funding", "update_funding_rates", "cancel_aggressive_orders_at_oi_cap", "reset_recent_ois"
USERS = "ABCDEF"


def place(user, side, price, lots):
    return f"place {user} {side} {price} {lots} 2 0 - 0"


def stored(user, side, price, lots, trigger, kind):
    """A trigger order: the change of an order that does not exist."""
    return f"modify {user} 999 {side} {price} {lots} t{trigger}/0/{kind} 0 - 1"


# A is short 1000, B and C are long 600 and 400. D, E and F have an order on each side.
OPEN = [place("A", 1, 50000, 1000), place("B", 0, 50000, 600), place("C", 0, 50000, 400)]
REST = [place("D", 0, 49990, 300), place("D", 1, 50010, 300), place("E", 0, 49980, 210), place("E", 1, 50020, 250),
        place("F", 0, 49500, 700), place("F", 1, 51000, 700)]
TRIGGERS = [stored("E", 1, 49000, 300, 49500, 1), stored("D", 0, 50900, 300, 50500, 1)]
# name: (operations, oracle price, main market at its cap, deadlines (user, second), samples, due steps)
CASES = {
    "quiet": (OPEN + REST, 50000, 1, "", (0.001,), ()),
    "funding": (OPEN + REST, 50000, 0, "", (0.001,), (F,)),
    "funding, negative": (OPEN + REST, 49400, 0, "", (-0.002, -0.001), (F,)),
    "funding, no samples": (OPEN + REST, 50000, 0, "", (), (F,)),
    "sample": (OPEN + REST, 50000, 0, "", (0.001,), (U,)),
    "sample, low oracle": (OPEN + REST, 49400, 0, "", (), (U,)),
    "cap, not reached": (OPEN + REST, 49400, 0, "", (), (C,)),
    "cap, bids": (OPEN + REST, 49400, 1, "", (), (C,)),
    "cap, asks": (OPEN + REST, 50600, 1, "", (), (C,)),
    "cap, bids at 1%": ([place("D", 0, p, 300) for p in (49491, 49489, 49490)], 49000, 1, "", (), (C,)),
    "cap, asks at 1%": ([place("D", 1, p, 300) for p in (50491, 50489, 50490)], 51000, 1, "", (), (C,)),
    "cap, users": ([place(u, 0, 49900 + i, 300 + i) for i, u in enumerate("BEBAE")], 49000, 1, "", (), (C,)),
    "cap, triggers": (OPEN + REST + TRIGGERS, 49000, 1, "", (), (C,)),
    "deadlines": (OPEN + REST, 50000, 0, "E20 D25 F26", (), ()),
    "deadline, triggers": (OPEN + REST + TRIGGERS, 50000, 0, "E20", (), ()),
    "recent interest": (OPEN + REST, 50000, 0, "", (), (R,)),
    "all": (OPEN + REST, 49400, 1, "E20", (0.001,), tuple(whole.GUARDS)),
    "all, triggers": (OPEN + REST + TRIGGERS, 50600, 1, "D20", (0.0001, 0.003), tuple(whole.GUARDS)),
}
# (run, address, old, new, what it shows)
CONTROLS = [
    ("cap, bids at 1%", 0x58F77AD, 0x87, 0x86, "an order more than 1% beyond the price is selected"),
    ("cap, asks", 0x58F786A, 0x84, 0x85, "the sign is changed for asks only"),
    ("cap, bids", 0x58F7964, 0x08, 0x09, "the status of these cancels is 8"),
    ("deadlines", 0x54ACA9A, 0x0F, 0x0E, "the status of the due cancels is 15"),
    ("all", 0x54AB8CD, 0xE8, 0xA9, "the records go to the publisher 0x593b2f0"),
]


class Orders(replay_trigger.TriggerWorld):
    def build(self, users, **options):
        """Without the two fields that ModifyWorld.build writes at the offsets of the other layout."""
        world.World.build(self, users, **options)
        self.tail_exceptions = []


class Active(whole.Whole, Orders):
    operations = ()
    blocks = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.slots.update(dict.fromkeys(GETENV, self.getenv))
        self.real = world.Real(image, self.slots.keys() | self.calls.keys())

    def getenv(self, cpu):
        cpu.regs[x.RAX] = 0

    def build(self, users):
        super().build([world.USERS[c] for c in USERS])

    def modify(self, user, key, row, always):
        reply, who, target = self.zero(0x70), self.new(20, user), self.zero(24)
        self.words(target + 8, key)
        self.call(MODIFY, (reply, self.S, who, target, self.new(56, row), always))
        return reply

    def place_all(self, operations):
        # The list of nd.Day hides the reader of the same name.
        kept = self.__dict__.pop("events")
        for operation in operations:
            reply = self.transact(operation)[0]
            require(reply.startswith("reply ok") or reply == "reply modify 0x1a2", f"{operation}: {reply}")
        self.events = kept

    def mark(self, name):
        """The steps end with a call of their timer."""
        if self.blocks is not None:
            self.blocks.append((name, self.lines, self.state(), self.samples()))
            self.lines = []

    def stat(self, cpu):
        super().stat(cpu)
        self.mark(self.steps_seen[-1])

    def tracker(self, cpu):
        super().tracker(cpu)
        self.mark(self.steps_seen[-1])

    def step(self, row):
        if row.va == PUBLISH and self.blocks is not None:
            lines, tags = world.World.events(self, self.regs[x.RDI])
            require(set(tags) <= {2, 3}, f"events {tags}")
            self.lines += lines
        return super().step(row)

    def samples(self):
        ring = self.q(self.S + QUOTES) + 0x18 + 0x120
        cap, rows, head, count = (self.q(ring + 8 * i) for i in range(4))
        out = []
        for i in range(count):
            key, _, values, length = (self.q(rows + 32 * ((head + i) % cap) + 8 * j) for j in range(4))
            out.append(f"samples {key} " + (",".join(f"{self.q(values + 8 * j):016x}" for j in range(length)) or "-"))
        return out


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(job):
    name, patches = job
    operations, price, capped, deadlines, samples, due = CASES[name]
    whole.Whole = Active
    w = whole.build(x.load_image(), due, True, patches)
    market, tracker = w.CH, w.q(w.S + QUOTES) + 0x18
    for at in SINK:
        w.declare(at, NONE.to_bytes(8, "little"))
    w.words(w.S + BAND, bits(0.25))
    w.place_all(operations)
    w.words(market + 0x10, 1)
    w.words(market + 0x50, 0)
    row = w.q(market + 0x150)
    w.words(row, price)
    w.words(row + 0x20, price)
    # The tracker of the premiums: samples, bound of the correction, value asked of the books.
    values = w.new(8 * max(1, len(samples)), b"".join(struct.pack("<d", v) for v in samples) or bytes(8))
    rows = w.zero(32)
    w.live.update({values: 8 * max(1, len(samples)), rows: 32})
    w.words(rows, 0, max(1, len(samples)), values, len(samples))
    w.words(tracker + 0x120, 1, rows, 0, 1)
    w.words(tracker + 0x140, bits(0.0005))
    w.words(tracker + 0x148, 10_000_000)
    if capped:
        node = w.zero(0xC8)
        w.memory.write(node + 0x62, 2, 1)
        w.words(market + 0x3D0, node, 0, 1)
    if deadlines:
        times = sorted((world.USERS[d[0]], (0, day.TODAY0, int(d[1:]), 0)) for d in deadlines.split())
        schedule.put_map(w, w.S + schedule.MAP, ("r", 0, len(times), times), set())
    before = (w.state(), w.samples())
    w.blocks, w.lines, w.steps_seen = [], [], []
    clocks = [w.zero(16) for _ in range(2)]
    for at in clocks:
        w.words(at, whole.NOW, 0)
    context = w.new(0x40, bytes([0xA5]) * 0x40)
    w.words(context, w.S, *clocks)
    end = "returns"
    try:
        w.call(whole.BEGIN, (context,))
        require(w.last == whole.RETURN or patches, "the return at the end")
    except Exception as error:
        if not patches:
            raise
        end = f"stops at {w.last:#x}: {type(error).__name__}"
    order = f"{name}: " + " ".join(map(str, w.steps_seen)) + f"; {end}"
    steps = ",".join(s for s in (F, U, C, R) if s in due) or "-"
    out = [f"scenario {name.replace(', ', '-').replace(' ', '-')} {USERS} {w.cash} 0", f"> day {day.TODAY0}",
           *("> " + o for o in operations),
           f"> begin {price} {capped} {deadlines.replace(' ', ',') or '-'} "
           f"{','.join(f'{bits(v):016x}' for v in samples) or '-'} {steps}", *before[0], *before[1]]
    last = before
    for step, lines, state, samples in w.blocks:
        if lines or (state, samples) != last:
            # The due deadlines are handled between the keys 3 and 4.
            out += [f"step {'deadlines' if step == 4 else step}", *lines, *state, *samples]
        last = (state, samples)
    require(patches or last == (w.state(), w.samples()) and not w.lines, "nothing after the last step")
    return out, order, w.steps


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
    texts = {VECTORS: "\n".join("\n".join(lines) for lines, _, _ in plain.values()) + "\n",
             HERE / "order.txt": "\n".join(order for _, order, _ in plain.values()) + "\n"}
    for path, text in texts.items():
        if save:
            path.write_text(text)
        require(path.read_text() == text, f"{path.name} differs")
    print(f"{len(plain)} whole runs match, {sum(steps for _, _, steps in plain.values())} instructions")
    for (name, at, _, _, why), (lines, order, _) in zip(CONTROLS, out[len(plain):]):
        require((lines, order) != plain[name][:2], f"undetected {at:#x}")
        changed = next((b for a, b in zip(plain[name][0], lines) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {changed[:90]}; {order.split('; ')[1]}")


if __name__ == "__main__":
    main()
