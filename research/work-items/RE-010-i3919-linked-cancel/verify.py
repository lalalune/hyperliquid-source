#!/usr/bin/env python3
"""Run #115's cancel of one order by a user on orders with links.

  python3 -B verify.py          # compare with target.txt, then the controls
  python3 -B verify.py --save   # rewrite target.txt
0x2c31910 (perpetual) and 0x2c31ae0 (spot) are the per-order cancels below the
action handler 0x2c6ad70. The target is read as data and interpreted by
tools/x86_115.py, never executed."""
import argparse
import hashlib
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-i3919-scheduled-cancel-spot-linked"))
import expire_world as w  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = {"perp": 0x2C31910, "spot": 0x2C31AE0}
INNER = {"perp": {0x23CDB30, w.PERP_UNLINK}, "spot": {0x23CDF70, w.SPOT_UNLINK, w.RELEASE}}
# Orders a to e are of account A, f is of account B.
ORDERS = {
    "perp": [("a", "A 0 49990 1000"), ("b", "A 0 49980 2000"), ("c", "A 1 50010 3000"), ("d", "A 1 50020 4000"),
             ("e", "A 0 49970 5000"), ("f", "B 0 49960 1000")],
    "spot": [("a", "A 0 49000 30000"), ("b", "A 0 48990 40000"), ("c", "A 1 51000 50000"), ("d", "A 1 51010 60000"),
             ("e", "A 0 48980 70000"), ("f", "B 0 48970 30000")],
}
# name: (links, cancels as <account><order>)
CASES = {
    "peers": (["peer a b"], ["Aa", "Aa"]),
    "parent": (["child a b c", "peer b c"], ["Aa", "Ab"]),
    "child": (["child a b c", "peer b c"], ["Ab", "Aa"]),
    "chain": (["child a b", "child b c"], ["Aa"]),
    "chain middle": (["child a b", "child b c"], ["Ab"]),
    "chain end": (["child a b", "child b c"], ["Ac"]),
    "peer of a parent": (["child a c", "peer a d"], ["Aa"]),
    "peer of a child": (["child a c d", "peer c e"], ["Aa"]),
    "another account": (["child a b", "peer c d"], ["Ba", "Bc", "Bf"]),
    "one by one": (["child a b c e"], ["Ab", "Ae", "Aa"]),
}
# One changed byte each: (market, case, address, old, new, why).
CONTROLS = [
    ("perp", "chain", 0x23CDEC3, 0x74, 0xEB, "the children go first (the call at 0x23cdee2)"),
    ("perp", "another account", 0x23CDC38, 0x85, 0x84, "only the owner can cancel"),
    ("perp", "peers", 0x23D4140, 0x55, 0xC3, "the link of the peer is cleared"),
    ("spot", "parent", 0x23CE359, 0x75, 0x74, "every child goes (the call at 0x23ce34d)"),
    ("spot", "peers", 0x23D3AF0, 0x55, 0xC3, "the link of the peer is cleared"),
]


def run(job):
    market, name, patches = job
    links, cancels = CASES[name]
    world = w.World(w.x.load_image(), patches)
    world.build([w.r.USERS[c] for c in "AB"])
    ids = {}
    for order, text in ORDERS[market]:
        ids[order] = str(100 + len(ids))
        reply = world.transact(f"{market} place {text} 2 " + ("0 - 0" if market == "perp" else "-"))
        w.require(reply[0].startswith("reply ok"), f"{text}: {reply}")
    for link in links:
        kind, *orders = link.split()
        world.transact(" ".join([market, kind, *(ids[o] for o in orders)]))
    names = {v: k for k, v in ids.items()}

    def state():
        out = []
        for oid in sorted(world.q(a + 8) for a in world.index_rows(world.B, 24)):
            parent, peer, children = world.links(oid)
            children = "".join(names[i] for i in children.split(",")) if children != "-" else "-"
            out.append(f"{names[str(oid)]}:{names.get(parent, '-')}{names.get(peer, '-')}{children}")
        rows = [r.split() for r in w.World.both(world)]
        world.B = world.PERP if market == "perp" else world.SPOT
        counts = [r[2] for who in "AB" for r in rows if r[:2] == ["orders", who]]
        holds = [r[4] for r in rows if r[:2] == ["balance", "A"]] if market == "spot" else []
        return " ".join([*out, "| open", *counts, *(["| hold", *holds] if holds else [])])

    lines = [state()]
    for cancel in cancels:
        out = world.new(16)
        user = world.new(20, w.r.USERS[cancel[0]])
        world.batches = []
        try:
            world.call(ENTRY[market], (out, world.S, 0, int(ids[cancel[1]]), user, 2))
            tag = world.memory.read(out, 2)
            code = f"{tag:#x}" + (f" reason {world.memory.read(out + 2, 1)} asset {world.memory.read(out + 4, 4)}"
                                  if tag != 0x1A2 else "")
            lines.append(f"cancel {cancel} {code} records {world.batches[0].split()[1]} => {state()}")
        except Exception as error:  # A control may stop the run.
            if not patches:
                raise
            return [*lines, "stops: " + type(error).__name__]
    w.require(patches or INNER[market] <= world.real.hit, "interpreted")
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = w.x.load_image()
    w.require(hashlib.sha256(image.blob).hexdigest() == TARGET, "node #115")
    for _, _, at, old, _, _ in CONTROLS:
        w.require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    runs = [(market, name) for market in ENTRY for name in CASES]
    jobs = [(*key, None) for key in runs] + [(m, n, {at: new}) for m, n, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    plain = dict(zip(runs, out))
    lines = []
    for (market, name), rows in plain.items():
        lines += [f"> {market} {name}: {', '.join(CASES[name][0])}", *rows]
    text = "\n".join(lines) + "\n"
    path = HERE / "target.txt"
    if save:
        path.write_text(text)
    w.require(path.read_text() == text, "target.txt differs")
    print(f"{len(runs)} runs with {sum(len(CASES[n][1]) for _, n in runs)} cancels match target.txt")
    for (market, name, at, _, _, why), rows in zip(CONTROLS, out[len(runs):]):
        w.require(rows != plain[market, name], f"undetected {at:#x}")
        print(f"control {at:#x} detected: {why}; {rows[-1]}")


if __name__ == "__main__":
    main()
