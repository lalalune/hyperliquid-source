#!/usr/bin/env python3
"""Run #115's cancel of a due `scheduleCancel` (0x2bf9910) on stored triggers.

  python3 -B verify.py          # compare with target.txt, then the controls
  python3 -B verify.py --save   # rewrite target.txt
The target is read as data and interpreted by tools/x86_115.py, never executed."""
import argparse
import hashlib
from concurrent.futures import ProcessPoolExecutor
import cancel_world as rp

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
C = "07" * 15 + "01"
SETUP = [
    "place A 1 50010 1000 2 0 - 0",                  # 100: rests, holds margin
    f"modify A 999 1 50000 500 t49000/0/1 0 {C} 1",  # 101: stored trigger, client ID
    f"modify A 999 0 50000 300 t51000/1/0 1 {C} 1",  # 102: newer, same client ID, reduce-only
    "modify B 999 1 50000 500 t49000/0/1 0 - 1",     # 103: stored trigger of another account
]
LAST = ["expire A", "expire A 1", "sweep A 1", "sweep A 0", "expire B"]
# One changed byte each: (address, old, new, last operation, why).
CONTROLS = [
    (0x22F20FC, 1, 0, "expire A", "the mode given to the sweep of a book"),
    (0x23F64CF, 0x74, 0x75, "expire A", "mode 0 selects no stored order"),
    (0x22F211F, 0x74, 0x75, "expire A", "the last argument 0 skips the TWAPs"),
]


def run(job):
    last, patches = job
    world = rp.World(rp.x.load_image(), patches)
    world.build([rp.r.USERS[c] for c in "AB"], cash=100_000_000)
    for op in SETUP:
        before = world.transact(op)
    try:
        after = world.transact(last)
    except Exception as error:  # A control may stop the run.
        if not patches:
            raise
        return ["stops: " + type(error).__name__]
    hit = world.real.hit
    rp.require({rp.SELECT, rp.UNLINK} <= hit, "the sweep was interpreted")
    state = [line for line in before if not line.startswith("reply")]
    return ["> " + last, *("before " + line for line in state), *after]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = rp.x.load_image()
    rp.require(hashlib.sha256(image.blob).hexdigest() == TARGET, "node #115")
    for at, old, _, _, _ in CONTROLS:
        rp.require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    jobs = [(last, None) for last in LAST]
    jobs += [(last, {at: new}) for at, _, new, last, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    plain = dict(zip(LAST, out))
    text = "\n".join(line for last in LAST for line in plain[last]) + "\n"
    path = rp.HERE / "target.txt"
    if save:
        path.write_text(text)
    rp.require(path.read_text() == text, "target.txt differs")
    after = lambda last: [l for l in plain[last] if l.startswith(("trigger ", "client ", "level "))]
    rp.require([l.split()[1:3] for l in after("expire A")] == [["B", "103"]], "only the trigger of B stays")
    rp.require(sum(l.startswith("trigger A") for l in after("sweep A 0")) == 2, "mode 0 keeps the triggers")
    print(f"{len(LAST)} runs match target.txt")
    for (at, _, _, last, why), lines in zip(CONTROLS, out[len(LAST):]):
        rp.require(lines != plain[last], f"undetected {at:#x}")
        print(f"control {at:#x} detected: {why}; {next((l for l in lines if l.startswith(('reply', 'stops'))), '')}")


if __name__ == "__main__":
    main()
