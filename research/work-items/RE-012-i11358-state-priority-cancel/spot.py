"""Extend the restored-order differential to the spot books and scheduled cancels."""
from pathlib import Path
import hashlib
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify import M, fixture, o


def spot_input():
    state = o.mp.load(fixture("live", 2.0))
    book = state["exchange"]["spot_books"][0]
    for side, price, slots in [(0, -49000, (1, 3)), (1, 60000, (0, 2))]:
        px, level = book["halfs"][side]["levels"][0]
        if px != price or level["s"]["n"] != 2:
            raise ValueError("unexpected spot level")
        priorities = []
        queue = []
        for slot in slots:
            order = book["bod"]["e"][slot][0][1]
            order.insert(next(i for i, (k, _) in enumerate(order) if k == "u"), ("P", 5))
            key = M(r=5, o=order["o"])
            priorities.append([key, slot])
            queue.append(M(t=o.base.T0, k=key))
        level.drop("z")
        level[2:2] = [("p", priorities), ("q", queue)]
    return o.mp.dump(state)


def replay():
    image = o.live.x.load_image()
    raw = spot_input()
    loaded = o.live.Loaded(image, raw)
    rows = []
    for group, actions in (
        ("spot", [(999, "B", "cloid", "10000:1"),
                  (1000, "B", "cancel", "10000:121"),
                  (1100, "B", "cancel", "10000:120"),
                  (1999, "A", "cloid", "10000:7"),
                  (2000, "A", "cancel", "10000:119")]),
        ("due", [(1000, "B", "scheduled", "-"), (2000, "A", "scheduled", "-")]),
    ):
        world = o.live.Live(image, loaded)
        if world.file() != raw:
            raise ValueError("spot fixture did not round trip")
        for dt, who, kind, arg in actions:
            ms = o.T0 + dt
            o.clock(world, ms)
            if kind == "scheduled":
                world.call(0x2BF9910, (world.S, world.new(20, o.NAMES[who]), 2, 0, 15, 0))
                tag = "done"
            else:
                tag = o.run(world, who, ms, kind, [arg])
            result = world.file()
            fields = [group, str(ms), who, kind, arg, tag, hashlib.sha256(result).hexdigest()]
            rows.append("\t".join(fields) + "\n")
    return "".join(rows)


def controls(first):
    image = o.live.x.load_image()
    loaded = o.live.Loaded(image, spot_input())
    for site in (0x58DFD97, 0x58E00F7):
        if image.blob[image.offset(site)] != 0x74:
            raise ValueError("unexpected branch")
        world = o.live.Live(image, loaded, {site: 0x75})
        ms = o.T0 + 999
        o.clock(world, ms)
        tag = o.run(world, "B", ms, "cloid", ["10000:1"])
        raw = world.file()
        level = o.mp.load(raw)["exchange"]["spot_books"][0]["halfs"][1]["levels"][0][1]
        ids = [key["o"] for key, _ in level["p"]]
        queued = [entry["k"]["o"] for entry in level["q"]]
        digest = hashlib.sha256(raw).hexdigest()
        changed = site == 0x58DFD97
        if (tag != "rows 0x1a2" or ids != ([118, 120] if changed else [118])
                or queued != [118, 120] or (digest != first) != changed):
            raise ValueError(f"wrong effect at {site:#x}")
        print(hex(site), tag, ids, queued, digest)


if __name__ == "__main__":
    rows = replay()
    if rows != (HERE / "spot.tsv").read_text():
        raise SystemExit("spot or scheduled priority cancellation differs")
    print(rows, end="")
    controls(rows.splitlines()[0].split("\t")[-1])
