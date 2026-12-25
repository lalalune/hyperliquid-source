"""Whole runs of begin_block 0x54a9c70 of node #115, from entry to return.

tools/x86_115.py interprets the instructions. Nothing of the target is executed.
"""
import argparse
import hashlib
import importlib.util
import struct
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPEC = importlib.util.spec_from_file_location(
    "prune", HERE.parent / "RE-008-node115-begin-block-prune-user-states/verify.py")
prune = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prune)
day, world, x, require = prune.nd, prune.r, prune.x, prune.nd.require

day.FANOUT = 0  # The runs of that packet stop there.
BEGIN, RETURN = 0x54A9C70, 0x54B3EA2
STAT, FREE_RATE = 0x3704070, 0x422C960
NONE = (1 << 63).to_bytes(8, "little")
SIZE = 0x4E20  # Bytes of the exchange that are compared.
NOW = day.TODAY0 | 25 << 32
# (period, last bucket) of the guards, in the exchange or in the row of the market.
GUARDS = {
    "distribute_funding": 0x4CC8, "update_funding_rates": 0x4CD8, "cancel_aggressive_orders_at_oi_cap": 0x4CE8,
    "prune_book_empty_user_states": 0x4CF8, "hyperliquidity_ensure_orders": 0x4B58,
    "validator_l1_vote_tracker_prune_expired": 0x4BE8, "reset_recent_ois": 0x3C0, "median_risk_free_rate": 0x4390,
    "refresh_main_perp_dex_stale_oracle": 0x4528, "refresh_hip3_stale_mark_pxs": 0x4D48,
    "apply_bole_liquidations": 0x718,
}
CONTROLS = [
    # (run, address, old, new, what it shows)
    ("refresh_main_perp_dex_stale_oracle", 0x54B0FBA, 0x77, 0x76, "the guard of the stale oracle step"),
    ("quiet", 0x54B24F8, 0x77, 0xEB, "the guard of the liquidation step"),
    ("all", 0x54ABDCE, 0x86, 0x87, "the guard of the prune step"),
    ("all", 0x54B0CD2, 0x85, 0x84, "the stale oracle step needs its limit at +0x4478"),
    ("all, with durations", 0x54B3E88, 0x13, 0x12, "the key of the last duration"),
]


class Whole(prune.Prune):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.steps_seen, self.last = [], 0
        self.calls[STAT] = self.slots[STAT] = self.stat
        self.calls[FREE_RATE] = self.slots[FREE_RATE] = self.free_rate
        self.real = world.Real(image, self.slots.keys() | self.calls.keys())

    def stat(self, cpu):
        super().stat(cpu)
        self.steps_seen.append(self.timed[-1])

    def free_rate(self, cpu):
        """Its body asks the global state of the process for the votes. Only the flag is read."""
        if self.memory.read(cpu.regs[x.RDI] + 0x20, 1):
            self.steps_seen.append("median_risk_free_rate")

    def tracker(self, cpu):
        self.steps_seen.append(cpu.regs[x.RSI] & 255)

    def step(self, row):
        self.last = row.va
        return super().step(row)


def build(image, due, keyed, patches):
    w = Whole(image, patches)
    w.build([world.USERS["A"]])
    w.setup_worker()
    exchange, raw = w.S, w.memory
    raw.put_bytes(exchange + 0x60, bytes(12))
    w.words(exchange + 0x60, NOW)
    raw.write(exchange + 0x6C, 4, day.TODAY0)
    for auction in day.AUCTIONS:
        raw.write(exchange + auction, 4, 2)
    # Fields that the world leaves out: two absent event lists and the durations by step.
    w.declare(0x11B0, NONE)
    w.declare(0xF58, NONE)
    w.declare(0x12D8, bytes(8) if keyed else (1 << 63 | 1).to_bytes(8, "little"))
    market = w.q(exchange + 0x1338)
    for at in (0x4FC, 0x4F0):
        w.words(market + at, NOW)
        raw.write(market + at + 8, 4, 0)
    asset = w.q(market + 0x150)
    w.words(asset + 0x10, day.TODAY0 | 5 << 32)
    raw.write(asset + 0x18, 4, 0)
    # One spot token of eight decimals and one row of quotes, without orders.
    token = w.zero(0x158)
    raw.write(token + 0x48, 2, 0x0808)
    w.words(exchange + 0xA8, 1, token, 1)
    quotes = w.zero(0x200)
    w.words(exchange + 0x4630, 1, quotes, 1)
    w.words(quotes, 1, w.B, 1)
    for at in (0x60, 0xA8, 0xF0):
        w.words(quotes + at, 0, 8, 0)
        w.words(quotes + at + 0x38, 1, 2)
    w.words(quotes + 0x138, 0, 8, 0, 0)
    w.words(exchange + 0x4648, 0, 8, 0)
    # The oracle is stale after ten seconds.
    w.words(exchange + 0x4478, 1, struct.unpack("<Q", struct.pack("<d", 10.0))[0])
    w.words(exchange + 0x10, 10000)
    if "refresh_main_perp_dex_stale_oracle" in due and "fresh" not in due:
        w.words(market + 0x4FC, day.TODAY0 | 5 << 32)
    raw.write(0x64FFE00, 8, 0x63F0230)  # fma for a CPU without the instruction
    for name, at in GUARDS.items():
        base = market if name == "reset_recent_ois" else exchange
        w.words(base + at, 1000 if name in due else day.NEVER, 0)
    return w


def run(job):
    name, due, keyed, patches = job
    w = build(x.load_image(), due, keyed, patches)
    raw, exchange = type(w.memory).bytes_at, w.S
    market = w.q(exchange + 0x1338)
    spans = [("", exchange, SIZE), ("market", market, 0x510)]
    before = [raw(w.memory, at, size) for _, at, size in spans]
    times = [w.zero(16) for _ in range(2)]
    for at in times:
        w.words(at, NOW, 0)
    context = w.new(0x40, bytes([0xA5]) * 0x40)
    w.words(context, exchange, *times)
    try:
        w.call(BEGIN, (context,))
        end = "returns"
        require(w.last == RETURN or patches, "the return at the end")
    except Exception as error:
        if not patches:
            raise
        end = f"stops at {w.last:#x}: {type(error).__name__}"
    out = [f"> {name}", "order " + (" ".join(map(str, w.steps_seen)) or "-")]
    words = []
    for (label, at, size), old in zip(spans, before):
        new = raw(w.memory, at, size)
        value = lambda i: int.from_bytes(new[i:i + 8], "little")
        show = lambda v: "heap" if x.HEAP_BASE <= v < x.HEAP_BASE + x.HEAP_SIZE else f"{v:#x}"
        words += [f"{label}+{i:#x}={show(value(i))}" for i in range(0, size, 8) if old[i:i + 8] != new[i:i + 8]]
    return out + ["writes " + " ".join(words), end]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    save = parser.parse_args().save
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "node #115")
    for _, at, old, _, _ in CONTROLS:
        require(image.blob[image.offset(at)] == old, f"byte at {at:#x}")
    cases = {"quiet": ((), False), **{name: ((name,), False) for name in GUARDS}, "fresh oracle": (("refresh_main_perp_dex_stale_oracle", "fresh"), False), "all": (tuple(GUARDS), False),
             "quiet, with durations": ((), True), "all, with durations": (tuple(GUARDS), True)}
    jobs = [(name, *case, None) for name, case in cases.items()]
    jobs += [(name, *cases[name], {at: new}) for name, at, _, new, _ in CONTROLS]
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(run, jobs))
    plain = dict(zip(cases, out))
    text = "\n".join("\n".join(rows) for rows in plain.values()) + "\n"
    path = HERE / "target.txt"
    if save:
        path.write_text(text)
    require(path.read_text() == text, "target.txt differs")
    print(f"{len(plain)} whole runs match target.txt")
    for (name, at, _, _, why), rows in zip(CONTROLS, out[len(plain):]):
        require(rows != plain[name], f"undetected {at:#x}")
        print(f"control {at:#x} detected: {why}; {rows[1][:110]}; {rows[-1]}")


if __name__ == "__main__":
    main()
