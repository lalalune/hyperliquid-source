#!/usr/bin/env python3
"""Run #115's cancel of a due `scheduleCancel` (0x2bf9910) on spot and linked orders.

  python3 -B verify.py          # compare with target.txt, then the controls
  python3 -B verify.py --save   # rewrite target.txt
The target is read as data and interpreted by tools/x86_115.py, never executed."""
import argparse
import hashlib
from concurrent.futures import ProcessPoolExecutor
import expire_world as w

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
C = "07" * 15 + "01"
SETUP = [
    "perp place A 1 50010 1000 2 0 - 0",           # 100: rests, holds margin
    "perp place A 0 49990 1000 2 0 - 0",           # 101
    f"perp trigger A 1 50000 500 t49000/0/1 0 {C}",  # 102: stored trigger order
    "perp place B 0 49980 1000 2 0 - 0",           # 103: another account
    f"spot place A 0 49000 40000 2 {C}",           # 104: holds the quote token
    "spot place A 1 51000 40000 2 -",              # 105: holds the base token
    "spot place B 1 49000 25000 2 -",              # 106: fills a part of 104
    "spot place B 1 52000 30000 2 -",              # 107: another account
]
LINKS = {
    "unlinked": [],
    "children": ["perp child 100 101 102", "spot child 104 105"],
    "reversed": ["perp child 102 101", "perp child 101 100", "spot child 105 104"],
    "peers": ["perp peer 100 101", "spot peer 104 105"],
    "stored peer": ["perp peer 101 102"],
    "family": ["perp child 100 101 102", "perp peer 101 102", "spot child 105 104", "spot peer 105 104"],
}
RUNS = [(name, "expire A") for name in LINKS] + [("family", "expire B")]
# One changed byte each: (address, old, new, why).
CONTROLS = [
    (0x23F6AF6, 0x74, 0x75, "the count of open orders goes down with each spot order"),
    (0x22F2205, 0x74, 0x75, "the spot books are swept"),
    (0x22F2261, 0x74, 0x75, "the last argument 0 skips the TWAPs"),
    (0x3C0DB0A, 0x01, 0x00, "the side of an order selects the token whose hold is released"),
]


def run(job):
    name, last, patches = job
    world = w.World(w.x.load_image(), patches)
    world.build([w.r.USERS[c] for c in "AB"])
    for op in SETUP:
        reply = world.transact(op)
        w.require(reply[0].startswith(("reply ok", "reply modify 0x1a2")), f"{op}: {reply}")
    for op in LINKS[name]:
        world.transact(op)
    before = world.both()
    try:
        reply = world.transact(last)
        after = world.both()
    except Exception as error:  # A control may stop the run.
        if not patches:
            raise
        return before, ["stops: " + type(error).__name__], []
    hit = world.real.hit
    w.require(patches or {w.PERP_SWEEP, w.SPOT_SWEEP, w.PERP_UNLINK, w.SPOT_UNLINK, w.RELEASE} <= hit, "interpreted")
    return before, reply, after


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = w.x.load_image()
    w.require(hashlib.sha256(image.blob).hexdigest() == TARGET, "node #115")
    for at, old, _, _ in CONTROLS:
        w.require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    jobs = [(*run, None) for run in RUNS]
    jobs += [("unlinked", "expire A", {at: new}) for at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    plain = dict(zip(RUNS, out))
    lines = ["> " + op for op in SETUP]
    for (name, last), (before, reply, after) in plain.items():
        lines += [f"> {name}: {last}", *("before " + line for line in before), *reply, *after]
    text = "\n".join(lines) + "\n"
    path = w.HERE / "target.txt"
    if save:
        path.write_text(text)
    w.require(path.read_text() == text, "target.txt differs")
    # The links change the state before the call but not the state after it.
    base = plain["unlinked", "expire A"]
    for name in LINKS:
        before, _, after = plain[name, "expire A"]
        w.require(after == base[2], f"{name}: the state after the call")
        w.require((before == base[0]) == (not LINKS[name]), f"{name}: the links are there")
    left = [line for line in base[2] if " A" in line and not line.startswith("perp user")]
    w.require(left == ["orders A 0", *(l for l in left if l.startswith("balance A "))], "nothing of A is left")
    w.require(all(int(l.split()[4]) == 0 for l in left[1:]), "nothing of A is on hold")
    print(f"{len(RUNS)} runs match target.txt; the links do not change the result")
    for (at, _, _, why), (_, reply, after) in zip(CONTROLS, out[len(RUNS):]):
        w.require((reply, after) != base[1:], f"undetected {at:#x}")
        print(f"control {at:#x} detected: {why}; {reply[0]}")


if __name__ == "__main__":
    main()
