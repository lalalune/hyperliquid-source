#!/usr/bin/env python3
"""Run #115's disableQuoteToken 0x2c53550 and freezeUser 0x2c55040 with their order cancels.

  python3 -B verify.py          # compare with target.txt, then the controls and the instructions
  python3 -B verify.py --save   # rewrite target.txt
The target is read as data and interpreted by tools/x86_115.py, never executed."""
import argparse
import hashlib
import random
from concurrent.futures import ProcessPoolExecutor

import off_world as o

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
C = "07" * 15
# Token 1 is a quote token near one USDC. Pairs 1 and 3 are quoted in it, pair 0 has it as its base.
RESTING = [
    "0 place A 0 990000 4000 2 -",             # 100: holds USDC
    "0 place A 1 1010000 5000 2 -",            # 101: holds token 1 as the base
    f"1 place A 0 49000 40000 2 {C}01",        # 102: holds token 1 as the quote
    "1 place B 1 49000 15000 2 -",             # 103: takes a part of 102
    "1 place B 1 51000 40000 2 -",             # 104: holds token 2
    f"1 place A 0 48000 30000 2 {C}02",        # 105
    "2 place A 1 48000 40000 2 -",             # 106: token 2 against USDC
    "3 place C 0 47000 60000 2 -",             # 107: a base token with other decimals
    "3 place B 1 52000 60000 2 -",             # 108
]
FAMILY = ["1 child 102 105", "3 child 107", "1 peer 105 102", "2 child 106"]
RUNS = {
    "rest, disable": (RESTING, "disable 1"),
    "linked, disable": (RESTING + FAMILY, "disable 1"),
    "no orders, disable": ([], "disable 1"),
    "twice, disable": (RESTING + ["disable 1"], "disable 1"),
    "not a quote token, disable": (RESTING, "disable 2"),
    "usdc, disable": (RESTING, "disable 0"),
    "rest, freeze A of 2": (RESTING, "freeze 2 A"),
    "linked, freeze A of 2": (RESTING + FAMILY, "freeze 2 A"),
    "rest, freeze B of 1": (RESTING, "freeze 1 B"),
    "rest, freeze A of 1": (RESTING, "freeze 1 A"),
    "rest, freeze C of 3": (RESTING, "freeze 3 C"),
    "freeze, disable": (RESTING + ["freeze 2 A"], "disable 1"),
}
# A trigger order of a spot market is refused, so no spot book has one: (operation, reply).
TRIGGERS = ["1 trigger A 1 50000 20000 48000/0/1 -", "1 trigger C 0 50000 20000 49000/1/0 -"]


def random_runs(count=36, seed=0x2C53550):
    rng = random.Random(seed)
    for n in range(count):
        ops, ids = [], {}
        for oid in range(100, 100 + rng.randrange(4, 14)):
            pair, who, side = rng.randrange(4), rng.choice("ABC"), rng.randrange(2)
            px = rng.choice((980000, 990000)) + 20000 * side if pair == 0 else rng.randrange(48000, 50000, 500) + 1500 * side
            lots = rng.randrange(1, 9) * (5000 if pair == 0 else 30000)
            ops.append("%d place %s %d %d %d 2 %s" % (pair, who, side, px, lots, rng.choice(("-", C + "%02x" % oid))))
        yield f"random {n}", ops, rng.choice(["disable 1"] * 9 + ["freeze %d %s" % (t, u) for t in (1, 2, 3) for u in "ABC"]), \
            rng.randrange(1 << 30)


# One changed byte each: (run, address, old, new, why).
CONTROLS = [
    ("rest, disable", 0x2C536D3, 0x84, 0x85, "the pairs of the quote token are swept"),
    ("rest, disable", 0x23E87DA, 0x01, 0x00, "the argument that also removes the user's entry"),
    ("rest, disable", 0x23F6AF6, 0x74, 0x75, "the count of open orders goes down with each order"),
    ("rest, disable", 0x3C0DB0A, 0x01, 0x00, "the side selects the token whose hold is released"),
    ("rest, freeze A of 2", 0x2C55099, 0x84, 0x85, "only a freeze cancels"),
]
CODE = {
    0x23E87D9: ("ba01000000", "mov edx, 1: trigger orders and the user's entry too"),
    0x23E87E8: ("41b90c000000", "mov r9d, 0xc: the reason of the cancels"),
}
CALLS = {0x2C53754: o.CANCEL_ALL, 0x2C53769: o.CANCEL_ALL_TWAPS, 0x2C5378B: o.EVENTS, 0x2C55193: o.CANCEL_USER}


def link(world, seed):
    """Random parents and peers between orders of one owner in one book."""
    rng, out = random.Random(seed), []
    for pair, world.B in enumerate(world.books):
        owned = {}
        for row in world.index_rows(world.B, 24):
            oid = world.q(row + 8)
            owned.setdefault(owner(world, oid), []).append(oid)
        for ids in owned.values():
            ids.sort()
            rng.shuffle(ids)
            if len(ids) > 1 and rng.random() < 0.7:
                count = rng.randrange(1, len(ids))
                out.append("%d child %s" % (pair, " ".join(map(str, ids[:count + 1]))))
            if len(ids) > 1 and rng.random() < 0.5:
                out.append("%d peer %d %d" % (pair, *ids[-2:]))
    return out


def owner(world, oid):
    slab = world.q(world.B + 0x88)
    for slot in (slab + 0x110 * i for i in range(world.q(world.B + 0x90))):
        if world.q(slot) != 2 and world.q(slot + 0xF0) == oid:
            return world.b(slot + o.OWNER_AT, 20)
    raise LookupError(oid)


def run(job):
    ops, last, seed, patches = job
    world = o.World(o.x.load_image(), patches)
    world.build([o.r.USERS[c] for c in "ABC"])
    if last.startswith("freeze") or any(op.startswith("freeze") for op in ops):
        for token in (1, 2, 3):
            world.op(f"privilege {token}")
    for op in ops:
        world.op(op)
    for op in link(world, seed) if seed is not None else []:
        world.op(op)
    before = world.view()
    try:
        reply = world.op(last)
        after = world.view()
    except Exception as error:  # A control may stop the run.
        if not patches:
            raise
        return before, ["stops: " + type(error).__name__], [], set()
    return before, reply, after, set(world.real.hit)


def triggers():
    world = o.World(o.x.load_image())
    world.build([o.r.USERS[c] for c in "ABC"])
    for op in RESTING:
        world.op(op)
    before = world.view()
    replies = [world.op(op)[0] for op in TRIGGERS]
    o.require(world.view() == before, "a refused trigger order changes nothing")
    return replies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = o.x.load_image()
    o.require(hashlib.sha256(image.blob).hexdigest() == TARGET, "node #115")
    byte = lambda at, n=1: bytes(image.blob[image.offset(at):image.offset(at) + n])
    for _, at, old, _, _ in CONTROLS:
        o.require(byte(at)[0] == old, f"byte at {at:#x}")
    for at, (code, _) in CODE.items():
        o.require(byte(at, len(code) // 2).hex() == code, f"code at {at:#x}")
    for at, to in CALLS.items():
        rel = int.from_bytes(byte(at + 1, 4), "little", signed=True)
        o.require(byte(at) == b"\xe8" and at + 5 + rel == to, f"call at {at:#x}")
    runs = {name: (ops, last, None) for name, (ops, last) in RUNS.items()}
    runs.update({name: (ops, last, seed) for name, ops, last, seed in random_runs()})
    jobs = [(*job, None) for job in runs.values()] + [(*runs[name], {at: new}) for name, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
        replies = pool.submit(triggers).result()
    hit = set().union(*(row[3] for row in out[:len(runs)]))
    wanted = {o.CANCEL_ALL, o.CANCEL_ALL_TWAPS, o.CANCEL_USER, o.CANCEL_USER_TWAPS, o.UNLINK, o.RELEASE}
    o.require(wanted <= hit, "interpreted")
    lines = [f"> {op}\n{reply}" for op, reply in zip(TRIGGERS, replies)]
    for (name, (_, last, _)), (before, reply, after, _) in zip(runs.items(), out):
        lines += [f"> {name}: {last}", *("before " + line for line in before), *reply, *("after " + line for line in after)]
    text = "\n".join(lines) + "\n"
    path = o.HERE / "target.txt"
    if save:
        path.write_text(text)
    o.require(path.read_text() == text, "target.txt differs")
    print(f"{len(runs)} runs match target.txt")
    plain = dict(zip(runs, out))
    o.require(plain["rest, disable"][2] == plain["linked, disable"][2], "links do not change the result")
    for (name, at, _, _, why), (_, reply, after, _) in zip(CONTROLS, out[len(runs):]):
        o.require((reply, after) != plain[name][1:3], f"undetected {at:#x}")
        print(f"control {at:#x} detected: {why}; {reply[0]}")
    # MANIFEST
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (o.HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'mutations.sh', 'off_world.py', 'offline.log', 'target.txt', 'verify.py']
    for line in (o.HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(None, 1)
        o.require(hashlib.sha256((o.HERE / name).read_bytes()).hexdigest() == digest, "digest of " + name)
    print(f"{len(CODE)} instructions, {len(CALLS)} calls and the manifest agree")


if __name__ == "__main__":
    main()
