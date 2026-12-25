"""begin_block of node #115 and its copy for the other state layout on the same markets.

  python3 -B verify.py

The markets and events are those of RE-008-i3919-begin-block-active-run. tools/x86_115.py interprets the
instructions. Nothing of the target is executed.
"""
import hashlib
import importlib.util
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("act", HERE.parent / "RE-008-i3919-begin-block-active-run/verify.py")
act = importlib.util.module_from_spec(spec)
spec.loader.exec_module(act)
whole, x, require = act.whole, act.x, act.require

FIRST, SECOND = 0x54A9C70, 0x54B66B0
PUBLISH = {FIRST: 0x593B2F0, SECOND: 0x593A7A0}
RETURN = {FIRST: 0x54B3EA2, SECOND: 0x54C058E}
# The state of the second has no field of WIDTH bytes at HOLE. Everything behind it moves down.
HOLE, WIDTH, SIZE = 0x7C0, 0xB70, 0x9000
# (run, address in the second function or below it, old, new, what it shows)
CONTROLS = [
    ("all", 0x54B827D, 0xE8, 0xA9, "the records go to the publisher 0x593a7a0"),
]


class Both(act.Active):
    entry = FIRST
    last_run = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        Both.last_run, self.published = self, []

    def mark(self, name):
        """The two functions measure different steps, so only the lines of the publisher are kept."""
        if self.blocks is not None:
            self.published += self.lines
            self.lines = []

    def call(self, function, args):
        if function != whole.BEGIN or self.entry == FIRST:
            return super().call(function, args)
        context, = args
        second = self.zero(SIZE)
        parts = ((self.S, second, HOLE), (self.S + HOLE + WIDTH, second + HOLE, SIZE - HOLE - WIDTH))
        for old, new, size in parts:
            self.memory.put_bytes(new, self.b(old, size))
        self.words(context, second)
        out = super().call(self.entry, args)
        for old, new, size in parts:
            self.memory.put_bytes(old, self.b(new, size))
        return out


def run(job):
    name, entry, patches = job
    act.Active, Both.entry, act.PUBLISH = Both, entry, PUBLISH[entry]
    # A patch that changes nothing turns off the checks of the steps and of the return in act.run.
    _, order, _ = act.run((name, patches or {entry: 0x55}))
    w = Both.last_run
    end = order.split("; ")[1]
    require(patches or (end, w.last) == ("returns", RETURN[entry]), f"{name}: {end}")
    steps = [step for step in w.steps_seen if isinstance(step, str)]
    return [end, *w.published, *w.lines, *w.state(), *w.samples()], steps, w.steps


def main():
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == whole.TARGET, "node #115")
    for _, at, old, _, _ in CONTROLS:
        require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    names = list(act.CASES)
    jobs = [(name, entry, None) for entry in RETURN for name in names]
    jobs += [(name, SECOND, {at: new}) for name, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    runs = {entry: dict(zip(names, out[i * len(names):])) for i, entry in enumerate(RETURN)}
    lines = sum(len(row[0]) for row in runs[FIRST].values())
    for name, row in runs[SECOND].items():
        require(row[:2] == runs[FIRST][name][:2], f"{name} differs")
    print(f"{len(names)} blocks give the same {lines} lines and the same steps in {FIRST:#x} and {SECOND:#x}, "
          f"{sum(row[2] for row in runs[SECOND].values())} instructions in the second")
    for (name, at, _, _, why), row in zip(CONTROLS, out[len(RETURN) * len(names):]):
        plain = runs[SECOND][name]
        require(row[:2] != plain[:2], f"undetected {at:#x}")
        changed = next((b for a, b in zip(plain[0], row[0]) if a != b), "fewer lines")
        print(f"control {at:#x} detected: {why}; {changed[:90]}")


if __name__ == "__main__":
    main()
