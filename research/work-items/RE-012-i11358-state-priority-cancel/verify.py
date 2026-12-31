"""Read the #115 ELF and interpret admission, cancellation and named-state writing."""
from pathlib import Path
import hashlib
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i11358-state-file-cancels"
sys.path[:0] = [str(BASE), str(HERE.parents[2] / "tools")]
import orders115 as o  # noqa: E402

M = o.M
CASES = [
    ("live", 2.0, [(1000, 102), (1200, 103), (1400, 104)]),
    ("boundary", 1.0, [(999, 102), (1000, 103)]),
    ("cursor", 2.0, [(1000, 104), (1200, 102)]),
    ("expired", 0.0, [(1000, 102), (1200, 103)]),
    ("queue", 1.0, [(999, 102), (1000, 103)]),
    ("cutoff", 1.0, [(1000, 104), (1100, 103)]),
]


def fixture(name, window):
    state = o.mp.load((BASE / "orders.rmp").read_bytes())
    exchange = state["exchange"]
    exchange["locus"]["msc"].put("apw", window)
    book = exchange["perp_dexs"][0]["books"][0]
    price, level = book["halfs"][1]["levels"][1]
    if price != 52000 or level["s"]["n"] != 4:
        raise ValueError("fixture changed")
    slots = [2, 3, 4, 8] if name in ("queue", "cutoff") else [2, 3]
    priorities = []
    queue = []
    for rate, slot in zip(range(5, 1, -1), slots):
        order = book["bod"]["e"][slot][0][1]
        order.insert(next(i for i, (key, _) in enumerate(order) if key == "u"), ("P", rate))
        key = M(r=rate, o=order["o"])
        priorities.append([key, slot])
        queue.append(M(t=o.base.T0, k=key))
    if name == "cutoff":
        # The lower-priority entry arrived first. Expiring it must also
        # evict the better price-time key without removing the order.
        queue[0], queue[1] = queue[1], queue[0]
        for entry in queue[1:]:
            entry.put("t", "2024-01-02T03:04:05.878")
    if name in ("queue", "cutoff", "expired"):
        level.drop("z")
    else:
        level.put("z", 4)
    if name != "expired":
        level[2:2] = [("p", priorities), ("q", queue)]
    return o.mp.dump(state)


def replay():
    image = o.live.x.load_image()
    rows = []
    for name, window, actions in CASES:
        raw = fixture(name, window)
        world = o.live.Live(image, o.live.Loaded(image, raw))
        if world.file() != raw:
            raise ValueError(name + " did not round trip")
        for elapsed, oid in actions:
            ms = o.T0 + elapsed
            o.clock(world, ms)
            tag = o.run(world, "B", ms, "cancel", [f"0:{oid}"])
            output = world.file()
            rows.append(f"{name}\t{ms}\t{oid}\t{tag}\t{hashlib.sha256(output).hexdigest()}\n")
    return "".join(rows)


def controls():
    image = o.live.x.load_image()
    loaded = o.live.Loaded(image, fixture("live", 2.0))
    ms = o.T0 + 1000
    for at in (0x58DFD97, 0x58E00F7):
        if image.blob[image.offset(at)] != 0x74:
            raise ValueError("unexpected priority branch")
        world = o.live.Live(image, loaded, {at: 0x75})
        o.clock(world, ms)
        tag = o.run(world, "B", ms, "cancel", ["0:102"])
        raw = world.file()
        book = o.mp.load(raw)["exchange"]["perp_dexs"][0]["books"][0]
        level = book["halfs"][1]["levels"][1][1]
        left = [key["o"] for key, slot in level["p"]]
        expected = [103] if at == 0x58DFD97 else [102, 103]
        if tag != "rows 0x1a2" or left != expected:
            raise ValueError(f"wrong effect at {at:#x}")
        print(hex(at), tag, left, hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    rows = replay()
    if rows != (HERE / "steps.tsv").read_text():
        raise SystemExit("priority cancellation state differs")
    print(rows, end="")
    controls()
