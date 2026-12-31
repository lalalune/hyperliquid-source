# SPDX-License-Identifier: MIT
"""Interpret #115's named erase, pending pass and checkpoint writer."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-clocks"))
import clocks115 as clocks  # noqa: E402

o, x, mp = clocks.o, clocks.x, clocks.mp
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPIRE, ERASE = 0x3be8660, 0x3be79a0
FIRST = bytes([0x41]) * 20
SERIES = {
    "missing": [(100, 300, "A", "two"), (150, 300, "A", "one"),
                (180, 300, "B", "missing"), (200, 300, "C", "missing"),
                (6100, 300, "A", "-"), (7200, 300, "A", "three")],
    "before": [(100, 300, "A", "two"), (6100, 299, "A", "-")],
    "due": [(100, 300, "A", "two"), (6100, 300, "A", "-")],
    "after": [(100, 300, "A", "two"), (6100, 301, "A", "-")],
    "owners": [(100, 300, "A", "one"), (130, 300, "B", "other"),
               (160, 300, "C", "other"), (6100, 300, "A", "-"),
               (6500, 300, "B", "new"), (7300, 300, "A", "-")],
    "account": [(100, 0, "A", "one"), (6100, 0, "A", "-")],
    "primary": [(100, 0, "A", "valid_forever"), (200, 0, "B", "valid_until 1704164655678"),
                (7000, 0, "A", "-")],
    "names": [(100, 0, "A", "one valid_until nope"),
              (120, 0, "A", "one valid_until 1"),
              (140, 0, "A", "one valid_forever")],
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def seed(label):
    doc = mp.load((clocks.HERE / "clocks.rmp").read_bytes())
    exchange = doc["exchange"]
    a = exchange["agent_tracker"]

    def add(owner, pairs):
        user = o.hexed(owner)
        agents = []
        for name, key in pairs:
            address = o.hexed(key)
            agents.append(o.M(n=name, a=address))
            a["agent_to_user"].append([address, user])
        a["user_to_extra_agents"].append([user, agents])

    add(o.A, [("one", FIRST), ("two", bytes([0x42])*20), ("three", bytes([0x43])*20)])
    if label in ("owners", "account"):
        a["address_to_nonce_set"].insert(1, [o.hexed(FIRST), [o.T0 - 5000]])
        for who in (o.B, o.C):
            add(who, [("other", bytes([who[0]+4])*20)])
    if label == "primary":
        for who in (o.A, o.B, o.C):
            key = o.hexed(bytes([who[0] + 7]) * 20)
            a["user_to_main_agent"].append([o.hexed(who), o.M(a=key)])
            a["agent_to_user"].append([key, o.hexed(who)])
    if label == "account":
        exchange["locus"]["ust"].append([o.hexed(FIRST), o.M()])
    return mp.dump(doc)


def run(world, delta, nanos, who, name):
    ms = o.T0 + delta
    if world.begin(ms * 1_000_000 + nanos):
        # Register setup at 0x54bad4e..0x54bad84. Supply the same block
        # time that the begin step just wrote, including its sub-ms tail.
        stamp = world.new(12, world.b(world.S + 0x60, 12))
        world.call(EXPIRE, (world.S + 0x3af0, stamp, world.S + 0x968))
    world.words(world.S, 0)
    status = "-"
    if name != "-":
        body = clocks.AGENT | {"agentAddress": o.hexed(bytes(20)), "agentName": name, "nonce": ms}
        result = world.admit(o.NAMES[who], ms, json.dumps(body), sender=o.E)
        need(result[0] in (14, 15), "reply variant")
        status = o.result(world, result, "agent")
    world.words(world.S, 0)
    return status, world.file()


def replay():
    image = x.load_image(expected=TARGET)
    need(image.relative()[0x64e7900] == EXPIRE, "pending slot")
    initial, rows = {}, []
    paths = set()
    for label, inputs in SERIES.items():
        data = seed(label)
        start = digest(data)
        if start not in initial:
            initial[start] = clocks.live.Loaded(image, data)
        w = clocks.World(image, initial[start])
        w.step_limit = 200_000_000
        need(w.file() == data, "initial writer")
        for args in inputs:
            status, checkpoint = run(w, *args)
            rows.append("\t".join(map(str, (label, start, *args, status, digest(checkpoint)))))
        paths.update(w.seen)
        if label in ("owners", "account"):
            rings = mp.load(checkpoint)["exchange"]["agent_tracker"]["address_to_nonce_set"]
            need((o.hexed(FIRST) in dict(rings)) == (label == "account"), "retained nonce")
    need({0x54848e0, ERASE, EXPIRE, 0x5480950} <= paths, "missing path")
    need(not paths.intersection((0x3be7200, 0x46f3fc0, 0x5ab80d0, 0x5ab7f60)), "grant or volume path")
    return ("\n".join(rows)+"\n").encode()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    actual = replay()
    need(actual == (HERE / "steps.tsv").read_bytes(), "checkpoint observations changed")
    print("Linux x86-64 node #115", TARGET)
    print(len(SERIES), "sequences", len(actual.splitlines()), "checkpoints", digest(actual))
